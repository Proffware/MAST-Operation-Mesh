(() => {
  'use strict';

  const VIEW_TITLES = {
    dashboard: 'System Overview',
    desktop: 'Remote Desktop',
    console: 'Persistent Console',
    files: 'File Manager',
    system: 'System & Windows',
    mesh: 'SI Mesh',
    approvals: 'Action Approvals',
    'rmm-tenants': 'Tenants & Policies',
    'rmm-alerts': 'Alerts & Predictive Health',
    'rmm-patches': 'Patch Management',
    'rmm-backups': 'Cloud Backup',
    'rmm-tickets': 'Tickets',
    'rmm-auto': 'Automation & Network',
    'rmm-docs': 'Documentation & Vault',
    'rmm-reports': 'Reports & Exports',
    'rmm-compliance': 'Compliance, RBAC & Ecosystem',
    settings: 'Settings & Audit'
  };

  const QUICK_COMMANDS = [
    'whoami', 'hostname', 'uptime', 'ipconfig /all', 'ip -br a', 'df -h', 'nvidia-smi', 'tasklist /fo table', 'ps aux'
  ];

  const ICONS = {
    pulse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    ram: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/></svg>',
    win: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><rect x="13" y="13" width="8" height="8" rx="1"/></svg>',
    net: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
    folder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
    chevron: '<svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>',
    pencil: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>',
    trash: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>'
  };

  const PROMPT_CARDS = [
    { icon: 'pulse', title: 'Fleet Health Summary', desc: 'Inspect CPU, RAM, GPU thermals, and service health across nodes.', prompt: 'Summarize overall fleet health' },
    { icon: 'ram', title: 'Top Memory Processes', desc: 'Rank active processes by RAM usage and flag anomalies.', prompt: 'Show top memory processes' },
    { icon: 'win', title: 'Arrange Open Windows', desc: 'List visible desktop windows and tile them into a clean grid.', prompt: 'List open windows and arrange them in a grid' },
    { icon: 'net', title: 'Listening Ports & Network', desc: 'Audit open TCP/UDP sockets and owning processes.', prompt: 'Show open listening ports and active connections' },
    { icon: 'folder', title: 'Inspect Desktop Files', desc: 'List files and folders on the target Desktop directory.', prompt: 'List files on Desktop' },
    { icon: 'eye', title: 'Analyze Live Screen', desc: 'Capture the active display and describe what is currently visible.', prompt: 'What is currently on screen?' }
  ];

  const state = {
    csrf: '',
    passwordConfigured: false,
    isLocalClient: true,
    activeView: 'dashboard',
    selectedNodeId: '',
    nodes: [],
    models: [],
    pendingApprovals: [],
    recentApprovals: [],
    pendingPower: [],
    localPendingPower: [],
    serverPendingPowerSupported: false,
    serverClockOffsetSec: 0,
    pendingPower: [],
    serverClockOffsetSec: 0,
    auditEntries: [],
    settings: null,
    dashFilter: 'all',
    dashSearch: '',
    dashSort: (() => { try { return localStorage.getItem('mass_dash_sort') || 'status'; } catch (_) { return 'status'; } })(),
    dashGroup: (() => { try { return localStorage.getItem('mass_dash_group') || 'none'; } catch (_) { return 'none'; } })(),
    dashCols: (() => { try { return localStorage.getItem('mass_dash_cols') || 'auto'; } catch (_) { return 'auto'; } })(),
    showActivity: (() => { try { return localStorage.getItem('mass_show_activity') !== '0'; } catch (_) { return true; } })(),
    cpuHistory: {},
    gpuHistory: {},
    expandedBranches: {},

    desktop: {
      nodeId: '', monitor: 0, monitors: [], connected: false, wasConnected: false,
      mode: 'mjpeg', fps: 30, quality: 78, scale: 1920,
      actualSize: false, captureKeys: false, pollTimer: null, lastMoveTs: 0
    },

    consoleTabs: [
      { id: 't1', title: 'Session 1', nodeId: '', cwd: '~', lines: [], history: [], histIdx: -1, pendingSudo: null, sudoPrompt: '' }
    ],
    activeConsoleTabId: 't1',
    nextConsoleSeq: 2,

    files: { nodeId: '', path: '', parentPath: '', roots: [], entries: [], loading: false, sort: 'type', filter: '', editingPath: '' },
    system: { nodeId: '', subtab: 'processes', processes: [], windows: [], filter: '' },
    rmmAutoTab: 'scripts',
    rmmCompTab: 'posture',

    mesh: {
      policy: (() => { try { const p = localStorage.getItem('mass_mesh_policy'); return (p === 'strict' || p === 'hybrid' || p === 'autonomous') ? p : 'hybrid'; } catch (_) { return 'hybrid'; } })(),
      attachScreen: false,
      controlsCollapsed: true,
      showChipsOnChat: false,
      sessionsCollapsed: (() => { try { return localStorage.getItem('mass_sessions_collapsed') !== '0'; } catch (_) { return true; } })(),
      brainKey: '',
      targetNodeId: null,
      busy: false,
      abortCtrl: null,
      liveTimer: null,
      shutdownTimers: {},
      threads: [],
      activeThreadId: ''
    }
  };

  const $ = (id) => document.getElementById(id);

  const UI_STATE_KEY = 'mass_webui_state_v1';
  const PENDING_POWER_KEY = 'mass_pending_power_v1';
  const PERSIST_EXCLUDE_IDS = new Set([
    'setup-code-input', 'setup-pw-input', 'setup-pw2-input',
    'login-username', 'token-input',
    'con-sudo-input', 'set-cur-pw', 'set-new-pw',
    'rmm-psa-token', 'rmm-ch-url', 'rmm-ch-chat', 'rmm-usr-pw', 'rmm-snmp-comm',
    'join-token-uri', 'files-upload-input', 'editor-content', 'clip-modal-txt', 'mem-md-editor'
  ]);
  const SETTINGS_DRAFT_IDS = new Set(['set-num-ctx', 'set-max-tokens', 'set-temp', 'set-ai-endpoints']);
  let uiStateReady = false;
  let uiStateRestoring = false;
  let uiSaveTimer = null;
  let savedSelectValues = {};
  let dirtySettingsDrafts = {};
  let savedScrolls = {};
  let activeMemModalSessionId = '';

  function savePendingPowerCache() {
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const nowMs = Date.now();
      const prunedLocal = (state.localPendingPower || []).filter(p => p && Number(p.execute_at_epoch) > nowSec - 5);
      state.localPendingPower = prunedLocal;
      const prunedTimers = {};
      Object.entries(state.mesh.shutdownTimers || {}).forEach(([k, t]) => {
        if (!t) return;
        if ((!t.cancelled && Number(t.expiresAt) > nowMs - 5000) || (t.cancelled && Number(t.cancelledAt || t.expiresAt || 0) > nowMs - 600000)) {
          prunedTimers[k] = t;
        }
      });
      state.mesh.shutdownTimers = prunedTimers;
      localStorage.setItem(PENDING_POWER_KEY, JSON.stringify({
        localPendingPower: prunedLocal,
        shutdownTimers: prunedTimers,
        updatedAt: nowMs
      }));
    } catch (_) {}
  }

  function loadPendingPowerCache() {
    try {
      const raw = localStorage.getItem(PENDING_POWER_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      const nowSec = Math.floor(Date.now() / 1000);
      const nowMs = Date.now();
      if (Array.isArray(parsed.localPendingPower)) {
        state.localPendingPower = parsed.localPendingPower.filter(p => p && Number(p.execute_at_epoch) > nowSec - 2);
      }
      if (parsed.shutdownTimers && typeof parsed.shutdownTimers === 'object') {
        const nextTimers = {};
        Object.entries(parsed.shutdownTimers).forEach(([k, t]) => {
          if (!t) return;
          if ((!t.cancelled && Number(t.expiresAt) > nowMs - 2000) || (t.cancelled && Number(t.cancelledAt || t.expiresAt || 0) > nowMs - 600000)) {
            nextTimers[k] = t;
          }
        });
        state.mesh.shutdownTimers = nextTimers;
      }
    } catch (_) {}
  }

  function getActivePendingPower() {
    const nowSec = Math.floor(Date.now() / 1000);
    const serverNow = nowSec - (Number(state.serverClockOffsetSec) || 0);
    const merged = [];
    const seen = new Set();
    (state.pendingPower || []).forEach(pp => {
      if (!pp || pp.status !== 'scheduled') return;
      if (Number(pp.execute_at_epoch) <= serverNow - 2) return;
      const key = `${pp.node_id}:${pp.mode}`;
      seen.add(key);
      merged.push(pp);
    });
    (state.localPendingPower || []).forEach(lp => {
      if (!lp || lp.status !== 'scheduled') return;
      if (Number(lp.execute_at_epoch) <= nowSec - 2) return;
      const key = `${lp.node_id}:${lp.mode}`;
      if (seen.has(key)) return;
      seen.add(key);
      merged.push(lp);
    });
    return merged;
  }

  function recordLocalPendingPower(nodeId, mode, delaySec, source = 'webui', actor = 'operator') {
    if (!nodeId) return;
    const m = String(mode || '').toLowerCase();
    if (m !== 'shutdown' && m !== 'restart') return;
    const dsec = Math.max(5, Number(delaySec) || 15);
    const nowSec = Math.floor(Date.now() / 1000);
    const rec = {
      id: 0,
      node_id: nodeId,
      mode: m,
      delay_sec: dsec,
      execute_at_epoch: nowSec + dsec,
      created_at_epoch: nowSec,
      approver: actor,
      actor,
      source,
      status: 'scheduled',
      localOnly: true
    };
    state.localPendingPower = (state.localPendingPower || []).filter(p => !(p.node_id === nodeId && p.mode === m));
    state.localPendingPower.push(rec);
    savePendingPowerCache();
    renderPendingPowerBanner();
    renderDashboard();
  }

  function clearPowerForNode(nodeId, mode = '') {
    if (!nodeId) return;
    const m = String(mode || '').toLowerCase();
    const nowMs = Date.now();
    state.localPendingPower = (state.localPendingPower || []).filter(p => !(p.node_id === nodeId && (!m || p.mode === m)));
    state.pendingPower = (state.pendingPower || []).filter(p => !(p.node_id === nodeId && (!m || p.mode === m)));
    Object.values(state.mesh.shutdownTimers || {}).forEach(t => {
      if (t && t.nodeId === nodeId && (!m || t.mode === m)) {
        t.cancelled = true;
        t.cancelledAt = nowMs;
      }
    });
    savePendingPowerCache();
    renderPendingPowerBanner();
    renderDashboard();
  }

  function modelKey(m) {
    if (!m) return '';
    return `${m.compute_node_id || 'master'}::${m.runtime || ''}::${m.id || m.name || ''}`;
  }

  function isPersistableControl(el) {
    if (!el || !el.id) return false;
    if (PERSIST_EXCLUDE_IDS.has(el.id)) return false;
    if (el.id.startsWith('dlg-')) return false;
    if (el.type === 'password' || el.type === 'file' || el.readOnly) return false;
    const shell = $('app-shell');
    if (!shell || !shell.contains(el)) return false;
    if (el.closest('#dialog-backdrop')) return false;
    return true;
  }

  function collectDraftsSnapshot() {
    const drafts = Object.assign({}, savedSelectValues);
    const shell = $('app-shell');
    if (!shell) return drafts;
    shell.querySelectorAll('input[id], textarea[id], select[id]').forEach(el => {
      if (!isPersistableControl(el)) return;
      if (SETTINGS_DRAFT_IDS.has(el.id)) {
        if (Object.prototype.hasOwnProperty.call(dirtySettingsDrafts, el.id)) {
          drafts[el.id] = dirtySettingsDrafts[el.id];
        } else {
          delete drafts[el.id];
        }
        return;
      }
      if (el.tagName === 'SELECT') {
        const hasRealOpts = el.options.length > 0 && (el.value !== '' || el.id === 'mesh-target' || (el.options.length > 1 && Array.from(el.options).some(o => o.value === '')));
        if (hasRealOpts) {
          drafts[el.id] = el.value;
          savedSelectValues[el.id] = el.value;
        }
        return;
      }
      if (el.type === 'checkbox') {
        drafts[el.id] = !!el.checked;
        return;
      }
      const val = String(el.value || '');
      if (val.length > 0) drafts[el.id] = val.slice(0, 100000);
      else delete drafts[el.id];
    });
    return drafts;
  }

  function captureEditorDraft() {
    return null;
  }

  function captureMemModalDraft() {
    return null;
  }

  function saveUiStateNow() {
    savePendingPowerCache();
    if (!uiStateReady || uiStateRestoring) return;
    if (uiSaveTimer) { clearTimeout(uiSaveTimer); uiSaveTimer = null; }
    try {
      const activeViewEl = $('view-' + state.activeView);
      if (activeViewEl && activeViewEl.scrollTop > 0) savedScrolls['view-' + state.activeView] = activeViewEl.scrollTop;
      const chatFeed = $('mesh-chat-feed');
      if (chatFeed && state.mesh.activeThreadId) savedScrolls['mesh-chat:' + state.mesh.activeThreadId] = chatFeed.scrollTop;
      const conOut = $('con-output');
      if (conOut && state.activeConsoleTabId) savedScrolls['con-out:' + state.activeConsoleTabId] = conOut.scrollTop;

      const curModel = selectedBrainModel();
      if (curModel) state.mesh.brainKey = modelKey(curModel);

      const payload = {
        v: 1,
        activeView: state.activeView,
        selectedNodeId: state.selectedNodeId,
        dashFilter: state.dashFilter,
        dashSearch: state.dashSearch,
        expandedBranches: state.expandedBranches,
        autoSync: $('auto-sync-toggle') ? !!$('auto-sync-toggle').checked : true,
        desktop: {
          nodeId: state.desktop.nodeId,
          monitor: state.desktop.monitor,
          mode: $('dt-mode') ? $('dt-mode').value : state.desktop.mode,
          fps: $('dt-fps') ? Number($('dt-fps').value) || 30 : state.desktop.fps,
          quality: $('dt-quality') ? Number($('dt-quality').value) || 78 : state.desktop.quality,
          scale: $('dt-scale') ? Number($('dt-scale').value) : state.desktop.scale,
          actualSize: !!state.desktop.actualSize,
          captureKeys: !!state.desktop.captureKeys,
          wasConnected: !!state.desktop.connected
        },
        consoleTabs: (state.consoleTabs || []).slice(0, 12).map(t => ({
          id: t.id,
          title: t.title,
          nodeId: t.nodeId || '',
          cwd: t.cwd || '~',
          lines: (t.lines || []).slice(-200),
          history: (t.history || []).slice(-50)
        })),
        activeConsoleTabId: state.activeConsoleTabId,
        nextConsoleSeq: state.nextConsoleSeq,
        conQuickOpen: !!($('con-quick-strip') && !$('con-quick-strip').classList.contains('hidden')),
        files: {
          nodeId: state.files.nodeId,
          path: state.files.path,
          sort: state.files.sort,
          filter: state.files.filter
        },
        editorDraft: captureEditorDraft(),
        memDraft: captureMemModalDraft(),
        transfersOpen: !!($('transfers-backdrop') && $('transfers-backdrop').classList.contains('open')),
        pendingApprovalsCache: (state.pendingApprovals || []).slice(0, 50),
        system: {
          nodeId: state.system.nodeId,
          subtab: state.system.subtab,
          filter: state.system.filter
        },
        rmmAutoTab: state.rmmAutoTab,
        rmmCompTab: state.rmmCompTab,
        mesh: {
          activeThreadId: state.mesh.activeThreadId,
          controlsCollapsed: !!state.mesh.controlsCollapsed,
          attachScreen: !!state.mesh.attachScreen,
          showChipsOnChat: !!state.mesh.showChipsOnChat,
          brainKey: state.mesh.brainKey || '',
          targetNodeId: state.mesh.targetNodeId
        },
        dirtySettingsDrafts,
        drafts: collectDraftsSnapshot(),
        scrolls: savedScrolls
      };
      localStorage.setItem(UI_STATE_KEY, JSON.stringify(payload));
    } catch (_) {}
  }

  function scheduleSaveUiState(immediate = false) {
    if (!uiStateReady || uiStateRestoring) return;
    if (immediate) { saveUiStateNow(); return; }
    if (uiSaveTimer) clearTimeout(uiSaveTimer);
    uiSaveTimer = setTimeout(saveUiStateNow, 180);
  }

  function applySystemSubtabUi(sub) {
    const valid = ['processes', 'windows', 'diagnostics'].includes(sub) ? sub : 'processes';
    state.system.subtab = valid;
    const seg = $('sys-sub-seg');
    if (seg) {
      seg.querySelectorAll('.seg-btn').forEach(p => p.setAttribute('aria-pressed', String(p.dataset.sub === valid)));
      requestAnimationFrame(() => positionSegThumb('sys-sub-seg', 'sys-sub-thumb'));
    }
    ['processes', 'windows', 'diagnostics'].forEach(s => $('sys-pane-' + s)?.classList.toggle('hidden', s !== valid));
  }

  function applyRmmAutoTabUi(tab) {
    const valid = ['scripts', 'tickets', 'network'].includes(tab) ? tab : 'scripts';
    state.rmmAutoTab = valid;
    const bar = $('rmm-auto-tabs');
    if (bar) bar.querySelectorAll('.btn').forEach(x => x.classList.toggle('active-tab', x.dataset.autoTab === valid));
    ['scripts', 'tickets', 'network'].forEach(k => $('rmm-auto-panel-' + k)?.classList.toggle('active', k === valid));
  }

  function applyRmmCompTabUi(tab) {
    const valid = ['posture', 'access', 'audit', 'ecosystem'].includes(tab) ? tab : 'posture';
    state.rmmCompTab = valid;
    const bar = $('rmm-comp-tabs');
    if (bar) bar.querySelectorAll('.btn').forEach(x => x.classList.toggle('active-tab', x.dataset.compTab === valid));
    ['posture', 'access', 'audit', 'ecosystem'].forEach(k => $('rmm-comp-panel-' + k)?.classList.toggle('active', k === valid));
  }

  function restoreUiStateBeforeSync() {
    loadPendingPowerCache();
    let saved = null;
    try {
      const raw = localStorage.getItem(UI_STATE_KEY);
      if (raw) saved = JSON.parse(raw);
    } catch (_) {}
    if (!saved || typeof saved !== 'object') {
      renderPendingPowerBanner();
      return null;
    }

    uiStateRestoring = true;
    try {
      if (Array.isArray(saved.pendingApprovalsCache) && !state.pendingApprovals.length) {
        state.pendingApprovals = saved.pendingApprovalsCache;
      }
      if (saved.activeView && VIEW_TITLES[saved.activeView]) state.activeView = saved.activeView;
      if (typeof saved.selectedNodeId === 'string') state.selectedNodeId = saved.selectedNodeId;
      if (saved.dashFilter === 'all' || saved.dashFilter === 'online' || saved.dashFilter === 'offline') {
        state.dashFilter = saved.dashFilter;
        const seg = $('dash-filter-seg');
        if (seg) seg.querySelectorAll('.seg-btn').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.filter === state.dashFilter)));
      }
      if (typeof saved.dashSearch === 'string') {
        state.dashSearch = saved.dashSearch;
        if ($('dash-search')) $('dash-search').value = saved.dashSearch;
      }
      if (saved.expandedBranches && typeof saved.expandedBranches === 'object') {
        state.expandedBranches = Object.assign({}, saved.expandedBranches);
      }
      if (typeof saved.autoSync === 'boolean' && $('auto-sync-toggle')) {
        $('auto-sync-toggle').checked = saved.autoSync;
      }

      if (saved.desktop && typeof saved.desktop === 'object') {
        const d = saved.desktop;
        if (typeof d.nodeId === 'string') state.desktop.nodeId = d.nodeId;
        if (Number.isFinite(Number(d.monitor))) state.desktop.monitor = Math.max(0, Number(d.monitor));
        if (d.mode === 'mjpeg' || d.mode === 'frame') { state.desktop.mode = d.mode; if ($('dt-mode')) $('dt-mode').value = d.mode; }
        if (Number.isFinite(Number(d.fps)) && $('dt-fps')) { state.desktop.fps = Number(d.fps); $('dt-fps').value = String(d.fps); }
        if (Number.isFinite(Number(d.quality)) && $('dt-quality')) { state.desktop.quality = Number(d.quality); $('dt-quality').value = String(d.quality); }
        if (Number.isFinite(Number(d.scale)) && $('dt-scale')) { state.desktop.scale = Number(d.scale); $('dt-scale').value = String(d.scale); }
        state.desktop.actualSize = !!d.actualSize;
        $('dt-stage')?.classList.toggle('actual-size', state.desktop.actualSize);
        if ($('dt-fit-btn')) $('dt-fit-btn').textContent = state.desktop.actualSize ? '1:1' : 'Fit';
        state.desktop.captureKeys = !!d.captureKeys;
        $('dt-stage')?.classList.toggle('kbd-active', state.desktop.captureKeys);
        if ($('dt-kbd-btn')) {
          $('dt-kbd-btn').textContent = 'Capture Keys: ' + (state.desktop.captureKeys ? 'On' : 'Off');
          $('dt-kbd-btn').className = state.desktop.captureKeys ? 'btn btn-accent btn-sm' : 'btn btn-sm';
        }
        state.desktop.wasConnected = !!d.wasConnected;
      }

      if (Array.isArray(saved.consoleTabs) && saved.consoleTabs.length) {
        state.consoleTabs = saved.consoleTabs.slice(0, 12).map((t, i) => ({
          id: String(t.id || ('t' + (i + 1))),
          title: String(t.title || ('Session ' + (i + 1))),
          nodeId: String(t.nodeId || ''),
          cwd: String(t.cwd || '~'),
          lines: Array.isArray(t.lines) ? t.lines.slice(-200) : [],
          history: Array.isArray(t.history) ? t.history.slice(-50) : [],
          histIdx: Array.isArray(t.history) ? t.history.length : -1,
          pendingSudo: null,
          sudoPrompt: ''
        }));
        if (saved.activeConsoleTabId && state.consoleTabs.some(t => t.id === saved.activeConsoleTabId)) {
          state.activeConsoleTabId = saved.activeConsoleTabId;
        } else {
          state.activeConsoleTabId = state.consoleTabs[0].id;
        }
        if (Number.isFinite(Number(saved.nextConsoleSeq))) {
          state.nextConsoleSeq = Math.max(state.consoleTabs.length + 1, Number(saved.nextConsoleSeq));
        }
      }
      if (typeof saved.conQuickOpen === 'boolean' && $('con-quick-strip')) {
        $('con-quick-strip').classList.toggle('hidden', !saved.conQuickOpen);
      }

      if (saved.files && typeof saved.files === 'object') {
        if (typeof saved.files.nodeId === 'string') state.files.nodeId = saved.files.nodeId;
        if (typeof saved.files.path === 'string') { state.files.path = saved.files.path; if ($('files-jump')) $('files-jump').value = saved.files.path; }
        if (typeof saved.files.sort === 'string') { state.files.sort = saved.files.sort; if ($('files-sort')) $('files-sort').value = saved.files.sort; }
        if (typeof saved.files.filter === 'string') { state.files.filter = saved.files.filter; if ($('files-filter')) $('files-filter').value = saved.files.filter; }
      }

      if (saved.system && typeof saved.system === 'object') {
        if (typeof saved.system.nodeId === 'string') state.system.nodeId = saved.system.nodeId;
        if (typeof saved.system.filter === 'string') { state.system.filter = saved.system.filter; if ($('sys-filter')) $('sys-filter').value = saved.system.filter; }
        applySystemSubtabUi(saved.system.subtab || 'processes');
      }

      if (saved.rmmAutoTab) applyRmmAutoTabUi(saved.rmmAutoTab);
      if (saved.rmmCompTab) applyRmmCompTabUi(saved.rmmCompTab);

      if (saved.mesh && typeof saved.mesh === 'object') {
        if (typeof saved.mesh.activeThreadId === 'string') state.mesh.activeThreadId = saved.mesh.activeThreadId;
        if (typeof saved.mesh.controlsCollapsed === 'boolean') state.mesh.controlsCollapsed = saved.mesh.controlsCollapsed;
        if (typeof saved.mesh.attachScreen === 'boolean') {
          state.mesh.attachScreen = saved.mesh.attachScreen;
          $('mesh-screen-toggle')?.classList.toggle('active', state.mesh.attachScreen);
          if ($('mesh-screen-label')) $('mesh-screen-label').textContent = 'Vision: ' + (state.mesh.attachScreen ? 'On' : 'Off');
        }
        if (typeof saved.mesh.showChipsOnChat === 'boolean') state.mesh.showChipsOnChat = saved.mesh.showChipsOnChat;
        if (typeof saved.mesh.brainKey === 'string') state.mesh.brainKey = saved.mesh.brainKey;
        if (saved.mesh.targetNodeId === null || typeof saved.mesh.targetNodeId === 'string') state.mesh.targetNodeId = saved.mesh.targetNodeId;
      }

      dirtySettingsDrafts = (saved.dirtySettingsDrafts && typeof saved.dirtySettingsDrafts === 'object') ? Object.assign({}, saved.dirtySettingsDrafts) : {};
      savedScrolls = (saved.scrolls && typeof saved.scrolls === 'object') ? Object.assign({}, saved.scrolls) : {};
      savedSelectValues = {};

      if (saved.drafts && typeof saved.drafts === 'object') {
        Object.entries(saved.drafts).forEach(([id, val]) => {
          const el = $(id);
          if (!el || !isPersistableControl(el)) return;
          if (el.tagName === 'SELECT') {
            savedSelectValues[id] = String(val);
            if (Array.from(el.options).some(o => o.value === String(val))) el.value = String(val);
          } else if (el.type === 'checkbox') {
            el.checked = !!val;
          } else {
            el.value = String(val);
          }
        });
      }
      const meshTa = $('mesh-input');
      if (meshTa && meshTa.value) {
        meshTa.style.height = 'auto';
        meshTa.style.height = Math.min(150, meshTa.scrollHeight) + 'px';
      }
      renderPendingPowerBanner();
    } catch (_) {}
    return saved;
  }

  function restoreScrollPos(el, key) {
    if (!el || !Object.prototype.hasOwnProperty.call(savedScrolls, key)) return;
    const top = Number(savedScrolls[key]) || 0;
    requestAnimationFrame(() => requestAnimationFrame(() => { el.scrollTop = top; }));
  }

  function bindUiPersistenceListeners() {
    const shell = $('app-shell');
    if (!shell || shell.dataset.persistBound === '1') return;
    shell.dataset.persistBound = '1';

    const onFieldEdit = (e) => {
      const el = e.target;
      if (!isPersistableControl(el)) return;
      if (SETTINGS_DRAFT_IDS.has(el.id)) dirtySettingsDrafts[el.id] = el.value;
      if (el.tagName === 'SELECT') savedSelectValues[el.id] = el.value;
      scheduleSaveUiState();
    };
    shell.addEventListener('input', onFieldEdit);
    shell.addEventListener('change', onFieldEdit);
    shell.addEventListener('click', () => {
      setTimeout(() => scheduleSaveUiState(), 40);
    });
    shell.addEventListener('scroll', (e) => {
      if (!uiStateReady || uiStateRestoring) return;
      const t = e.target;
      if (!t || !t.id) return;
      if (t.classList && t.classList.contains('view')) {
        savedScrolls[t.id] = t.scrollTop;
        scheduleSaveUiState();
      } else if (t.id === 'mesh-chat-feed' && state.mesh.activeThreadId) {
        savedScrolls['mesh-chat:' + state.mesh.activeThreadId] = t.scrollTop;
        scheduleSaveUiState();
      } else if (t.id === 'con-output' && state.activeConsoleTabId) {
        savedScrolls['con-out:' + state.activeConsoleTabId] = t.scrollTop;
        scheduleSaveUiState();
      }
    }, true);

    window.addEventListener('beforeunload', saveUiStateNow);
    window.addEventListener('pagehide', saveUiStateNow);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') saveUiStateNow();
    });
  }

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  const tone = (v, warn = 80, danger = 92) => {
    const n = Number(v) || 0;
    return n >= danger ? 'danger' : n >= warn ? 'warn' : 'normal';
  };
  const toneColor = (t) => t === 'danger' ? 'var(--danger)' : (t === 'warn' ? 'var(--warn)' : 'var(--cream)');
  const toneTextClass = (t) => t === 'danger' ? 'is-danger' : (t === 'warn' ? 'is-warn' : '');
  const toneBarClass = (t) => t === 'danger' ? 'danger' : (t === 'warn' ? 'warn' : '');

  function statusDotSvg(filled, toneCls = '', title = '') {
    const cls = toneCls || (filled ? 'online' : 'offline');
    const titleAttr = title ? ` aria-label="${esc(title)}"` : ' aria-hidden="true"';
    if (filled) {
      return `<svg class="status-svg ${cls}" viewBox="0 0 12 12" shape-rendering="geometricPrecision"${titleAttr}><circle cx="6" cy="6" r="4" fill="currentColor"/></svg>`;
    }
    return `<svg class="status-svg ${cls}" viewBox="0 0 12 12" shape-rendering="geometricPrecision"${titleAttr}><circle cx="6" cy="6" r="4.1" fill="none" stroke="currentColor" stroke-width="1.65"/></svg>`;
  }

  function utf8ToBase64(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    const kb = n / 1024;
    if (kb < 1024) return kb.toFixed(1) + ' KB';
    const mb = kb / 1024;
    if (mb < 1024) return mb.toFixed(1) + ' MB';
    return (mb / 1024).toFixed(2) + ' GB';
  }

  function formatUptime(sec) {
    const s = Number(sec) || 0;
    if (s <= 0) return '-';
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function formatEpoch(ep) {
    const n = Number(ep) || 0;
    return n <= 0 ? '-' : new Date(n * 1000).toISOString().slice(0, 16).replace('T', ' ');
  }

  function titleCase(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Unknown'; }

  function toast(msg, kind = 'info') {
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.textContent = msg;
    $('toast-host').appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  function positionSegThumb(containerId, thumbId) {
    const box = $(containerId);
    const thumb = $(thumbId);
    if (!box || !thumb) return;
    const active = box.querySelector('.seg-btn[aria-pressed="true"]');
    if (!active) return;
    const boxRect = box.getBoundingClientRect();
    const actRect = active.getBoundingClientRect();
    const cs = getComputedStyle(box);
    const borderLeft = parseFloat(cs.borderLeftWidth) || 0;
    const borderTop = parseFloat(cs.borderTopWidth) || 0;
    const x = actRect.left - boxRect.left - borderLeft;
    const y = actRect.top - boxRect.top - borderTop;
    const w = actRect.width;
    const h = actRect.height;
    if (w > 0 && h > 0) {
      thumb.style.top = y.toFixed(2) + 'px';
      thumb.style.bottom = 'auto';
      thumb.style.height = h.toFixed(2) + 'px';
      thumb.style.width = w.toFixed(2) + 'px';
      thumb.style.transform = `translate3d(${x.toFixed(2)}px, 0, 0)`;
    }
  }

  function repositionAllThumbs() {
    positionSegThumb('dash-filter-seg', 'dash-filter-thumb');
    positionSegThumb('sys-sub-seg', 'sys-sub-thumb');
    positionSegThumb('mesh-policy-seg', 'mesh-policy-thumb');
    positionSegThumb('theme-seg', 'theme-thumb');
  }
  window.addEventListener('resize', repositionAllThumbs);
  if (document.fonts?.ready) document.fonts.ready.then(() => requestAnimationFrame(repositionAllThumbs));
  if (typeof ResizeObserver !== 'undefined') {
    const segRo = new ResizeObserver(() => requestAnimationFrame(repositionAllThumbs));
    ['dash-filter-seg', 'sys-sub-seg', 'mesh-policy-seg', 'theme-seg'].forEach(id => {
      const el = $(id); if (el) segRo.observe(el);
    });
  }

  let mermaidReady = false;

  function applyTheme(mode) {
    const m = mode === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', m);
    try { localStorage.setItem('mass_theme', m); } catch (_) {}
    const seg = $('theme-seg');
    if (seg) {
      seg.querySelectorAll('.seg-btn').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.themeVal === m)));
      requestAnimationFrame(() => positionSegThumb('theme-seg', 'theme-thumb'));
    }
    mermaidReady = false;
    const tb = $('topbar-theme-btn');
    if (tb) tb.textContent = m === 'light' ? 'Dark' : 'Light';
  }
  applyTheme((() => { try { return localStorage.getItem('mass_theme') || 'dark'; } catch (_) { return 'dark'; } })());
  if ($('topbar-theme-btn')) {
    $('topbar-theme-btn').onclick = () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      applyTheme(cur === 'light' ? 'dark' : 'light');
    };
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.method && opts.method !== 'GET') {
      headers['X-MASS-CSRF'] = state.csrf;
      if (opts.body !== undefined && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method: opts.method || 'GET',
      credentials: 'same-origin',
      headers,
      body: opts.body,
      signal: opts.signal
    });
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      showLogin();
      throw new Error('Session expired');
    }
    const text = await res.text();
    let json = {};
    try { json = text ? JSON.parse(text) : {}; } catch (_) { json = { ok: false, error: text }; }
    return { status: res.status, ok: res.ok, data: json };
  }

  function showLogin(preferSetup) {
    stopDesktopStream();
    $('app-shell').classList.add('hidden');
    $('login-gate').classList.remove('hidden');
    const useSetup = (preferSetup !== undefined) ? preferSetup : !state.passwordConfigured;
    $('setup-panel').classList.toggle('hidden', !useSetup);
    $('signin-panel').classList.toggle('hidden', useSetup);
    $('setup-code-wrap').classList.toggle('hidden', state.isLocalClient);
    $('back-to-setup-wrap').classList.toggle('hidden', state.passwordConfigured);
    if (useSetup) ($('setup-code-wrap').classList.contains('hidden') ? $('setup-pw-input') : $('setup-code-input')).focus();
    else $('token-input').focus();
  }

  function showApp() {
    $('login-gate').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
    requestAnimationFrame(repositionAllThumbs);
  }

  function openDialog({ title, bodyHtml, buttons, large }) {
    $('dialog-box').classList.toggle('modal-lg', !!large);
    $('dialog-title').textContent = title;
    $('dialog-body').innerHTML = bodyHtml;
    const foot = $('dialog-foot');
    foot.innerHTML = '';
    buttons.forEach(b => {
      const btn = document.createElement('button');
      btn.className = 'btn ' + (b.cls || '');
      btn.textContent = b.label;
      btn.onclick = () => { if (b.onClick) b.onClick(closeDialog); else closeDialog(); };
      foot.appendChild(btn);
    });
    $('dialog-backdrop').classList.add('open');
  }
  function closeDialog() {
    $('dialog-backdrop').classList.remove('open');
    if (activeMemModalSessionId) {
      activeMemModalSessionId = '';
      scheduleSaveUiState(true);
    }
  }
  $('dialog-close').onclick = closeDialog;
  $('dialog-backdrop').onclick = (e) => { if (e.target === $('dialog-backdrop')) closeDialog(); };

  function switchView(view, opts = {}) {
    if (!VIEW_TITLES[view]) return;
    if (state.activeView === 'desktop' && view !== 'desktop') stopDesktopStream();
    state.activeView = view;
    $('topbar-title').textContent = VIEW_TITLES[view];
    document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === view));
    document.querySelectorAll('.view').forEach(el => el.classList.toggle('active', el.id === 'view-' + view));
    requestAnimationFrame(repositionAllThumbs);
    scheduleSaveUiState();

    if (opts.deferFetch) return;
    if (view === 'desktop') refreshDesktopMonitors();
    if (view === 'files' && state.files.nodeId && (!state.files.path || !state.files.entries.length)) browseFiles(state.files.path || '');
    if (view === 'system') refreshSystemView();
    if (view === 'mesh') updateMeshChrome();
    if (view === 'approvals') fetchApprovals();
    if (view === 'rmm-tenants') loadRmmTenantsView();
    if (view === 'rmm-alerts') loadRmmAlertsView();
    if (view === 'rmm-patches') { loadPatchMatrix(); loadRmmSnapshots(); }
    if (view === 'rmm-backups') loadBackupsView();
    if (view === 'rmm-tickets') loadTicketsView();
    if (view === 'rmm-auto') loadRmmAutoView();
    if (view === 'rmm-docs' && window.__mastLoadDocsView) window.__mastLoadDocsView();
    if (view === 'rmm-reports' && window.__mastLoadReportsView) window.__mastLoadReportsView();
    if (view === 'rmm-compliance') loadRmmComplianceView();
    if (view === 'settings') { fetchSettings(); fetchAudit(); }
  }
  document.querySelectorAll('.nav-item').forEach(btn => { btn.onclick = () => switchView(btn.dataset.view); });

  function primaryNodeId() {
    const online = state.nodes.find(n => n.online);
    return (online || state.nodes[0])?.node_id || '';
  }

  function populateNodeSelect(sel, selectedVal, includeAllLabel) {
    if (!sel) return;
    const prev = selectedVal !== undefined
      ? selectedVal
      : (sel.value || (!includeAllLabel ? (savedSelectValues[sel.id] || '') : ''));
    sel.innerHTML = '';
    if (includeAllLabel) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = includeAllLabel;
      sel.appendChild(opt);
    }
    if (!state.nodes.length && !includeAllLabel) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No nodes connected';
      sel.appendChild(opt);
      return;
    }
    state.nodes.forEach(n => {
      const opt = document.createElement('option');
      opt.value = n.node_id;
      opt.textContent = `${n.hostname || n.node_id} (${n.online ? 'online' : 'offline'})`;
      sel.appendChild(opt);
    });
    if (prev === '' && includeAllLabel) {
      sel.value = '';
    } else if (prev && Array.from(sel.options).some(o => o.value === prev)) {
      sel.value = prev;
    } else if (!includeAllLabel && sel.options.length) {
      sel.value = primaryNodeId() || sel.options[0].value;
    }
  }

  function syncNodeSelectors() {
    const def = primaryNodeId();
    const hasNode = (id) => !!id && state.nodes.some(n => n.node_id === id);
    if (!state.selectedNodeId || (state.nodes.length && !hasNode(state.selectedNodeId))) state.selectedNodeId = def;
    if (!state.desktop.nodeId || (state.nodes.length && !hasNode(state.desktop.nodeId))) state.desktop.nodeId = def;
    if (!state.files.nodeId || (state.nodes.length && !hasNode(state.files.nodeId))) state.files.nodeId = def;
    if (!state.system.nodeId || (state.nodes.length && !hasNode(state.system.nodeId))) state.system.nodeId = def;
    state.consoleTabs.forEach(t => { if (!t.nodeId || (state.nodes.length && !hasNode(t.nodeId))) t.nodeId = def; });

    populateNodeSelect($('dt-node'), state.desktop.nodeId);
    populateNodeSelect($('con-node'), activeConsoleTab().nodeId);
    populateNodeSelect($('files-node'), state.files.nodeId);
    populateNodeSelect($('sys-node'), state.system.nodeId);
    const meshTargetVal = state.mesh.targetNodeId === null
      ? def
      : (state.mesh.targetNodeId === '' ? '' : (hasNode(state.mesh.targetNodeId) || !state.nodes.length ? state.mesh.targetNodeId : def));
    populateNodeSelect($('mesh-target'), meshTargetVal, 'All Nodes (Cluster)');
    populateNodeSelect($('xfer-src-node'), savedSelectValues['xfer-src-node'] || state.files.nodeId);
    populateNodeSelect($('xfer-dst-node'), savedSelectValues['xfer-dst-node'] || state.nodes.find(n => n.node_id !== state.files.nodeId)?.node_id || def);
    ['rmm-assign-node', 'rmm-ops-node', 'rmm-sc-run-node', 'rmm-tk-node', 'rmm-net-node', 'rmm-comp-node'].forEach(id => {
      const sel = $(id);
      if (sel) populateNodeSelect(sel, sel.value || savedSelectValues[id] || def);
    });
    updateMeshChrome();
  }

  function setNavCount(id, count, tooltipText) {
    const el = $(id);
    if (!el) return;
    el.dataset.value = String(count);
    el.textContent = String(count);
    if (tooltipText) el.title = tooltipText;
  }


  async function fetchNodes() {
    const r = await api('/api/nodes');
    if (!r.ok) return;
    state.nodes = r.data.nodes || [];
    state.nodes.forEach(n => {
      if (n.online) {
        if (!state.cpuHistory[n.node_id]) state.cpuHistory[n.node_id] = [];
        state.cpuHistory[n.node_id].push(Number(n.cpu_percent) || 0);
        if (state.cpuHistory[n.node_id].length > 24) state.cpuHistory[n.node_id].shift();
        if (!state.gpuHistory[n.node_id]) state.gpuHistory[n.node_id] = [];
        state.gpuHistory[n.node_id].push(Number(n.gpu_percent) || 0);
        if (state.gpuHistory[n.node_id].length > 24) state.gpuHistory[n.node_id].shift();
      }
    });
    syncNodeSelectors();
    renderDashboard();
  }

  async function fetchMeshModels() {
    const r = await api('/api/mesh/models');
    if (!r.ok) return;
    state.models = r.data.models || [];
    const cnt = state.models.length;
    setNavCount('nav-models-badge', cnt, `${cnt} discovered AI ${cnt === 1 ? 'model' : 'models'}`);
    const kpi = $('kpi-models');
    kpi.textContent = cnt;
    kpi.classList.toggle('val-zero', cnt === 0);
    kpi.style.color = '';
    $('kpi-models-sub').textContent = cnt > 0 ? 'Ready across mesh' : 'No active runtimes';
    renderBrainSelector();
    updateMeshChrome();
  }

  async function fetchApprovals() {
    const r = await api('/api/approvals');
    if (!r.ok) return;
    const prevKey = (state.pendingApprovals || []).map(x => x.action_id).join(',');
    state.pendingApprovals = r.data.pending_actions || [];
    state.recentApprovals = r.data.recent_actions || [];
    const cnt = state.pendingApprovals.length;
    setNavCount('nav-approvals-badge', cnt, `${cnt} pending ${cnt === 1 ? 'approval' : 'approvals'}`);
    const kpi = $('kpi-approvals');
    kpi.textContent = cnt;
    kpi.classList.toggle('val-zero', cnt === 0);
    kpi.style.color = cnt > 0 ? 'var(--warn)' : '';
    $('kpi-approvals-tile').classList.toggle('alert-active', cnt > 0);
    $('kpi-approvals-sub').textContent = cnt > 0 ? 'Action required' : 'Queue clear';
    renderApprovals();
    const nextKey = state.pendingApprovals.map(x => x.action_id).join(',');
    if (prevKey !== nextKey && state.activeView === 'mesh') {
      renderMeshChat(true);
    }
  }

  async function fetchSettings() {
    const r = await api('/api/settings');
    if (!r.ok) return;
    state.settings = r.data;
    const m = r.data.master || {};
    $('sidebar-version').textContent = `Master ${m.version || 'V6.1.0'}`;
    if ($('master-host-label')) $('master-host-label').textContent = m.hostname || 'Master';
    updateSidebarNodeCapacity();
    const polEl = $('sidebar-policy-label');
    if (polEl) {
      if (r.data.full_access) {
        polEl.textContent = 'Full Access';
        polEl.style.color = 'var(--danger)';
      } else {
        polEl.textContent = 'Restricted';
        polEl.style.color = 'var(--text-3)';
      }
    }
    renderSettings();
    if (r.data && Array.isArray(r.data.schema) && typeof hydrateUnifiedSettings === 'function') {
      hydrateUnifiedSettings(r.data);
    }
  }

  async function fetchAudit() {
    const lim = $('audit-limit')?.value || '100';
    const r = await api('/api/audit?limit=' + encodeURIComponent(lim));
    if (!r.ok) return;
    state.auditEntries = r.data.entries || [];
    renderAudit();
    renderActivityFeed();
  }

  async function syncAll(includeModels = false) {
    try {
      const jobs = [fetchNodes(), fetchApprovals(), fetchSettings(), fetchAudit(), fetchRmmAlertBadge(), fetchPendingPower()];
      if (includeModels) jobs.push(fetchMeshModels());
      await Promise.all(jobs);
      $('conn-pill').classList.remove('disconnected');
      $('conn-dot').innerHTML = statusDotSvg(true, 'online', 'Connected');
      $('conn-text').textContent = 'Connected';
      $('conn-proto').textContent = 'Master mTLS';
    } catch (_) {
      $('conn-pill').classList.add('disconnected');
      $('conn-dot').innerHTML = statusDotSvg(false, 'danger', 'Disconnected');
      $('conn-text').textContent = 'Disconnected';
      $('conn-proto').textContent = 'Retrying';
    }
  }


  function buildSparklineSvg(values, color) {
    const ptsArr = (values && values.length >= 2) ? values : [values?.[0] || 0, values?.[0] || 0];
    const w = 112, h = 28, padY = 3;
    const coords = ptsArr.map((v, i) => {
      const x = (i / (ptsArr.length - 1)) * w;
      const y = h - padY - (Math.max(0, Math.min(100, v)) / 100) * (h - padY * 2);
      return [x, y];
    });
    const linePts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    const [lastX, lastY] = coords[coords.length - 1];
    return `<div class="sparkline-wrap"><svg class="sparkline" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <polyline fill="none" stroke="${color}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="${linePts}"/>
      <circle cx="${lastX.toFixed(1)}" cy="${lastY.toFixed(1)}" r="2.2" fill="${color}"/>
    </svg></div>`;
  }

  function renderActivityFeed() {
    const host = $('dash-activity-list');
    if (!host) return;
    const recent = state.auditEntries.slice(0, 14);
    if (!recent.length) {
      host.innerHTML = `<div style="padding:18px 12px;color:var(--text-3);font-size:12.5px;text-align:center;">No recent events logged.</div>`;
      return;
    }
    host.innerHTML = recent.map(ev => {
      const ok = ev.result === 'ok';
      const bad = (ev.result || '').includes('reject') || (ev.result || '').includes('fail') || (ev.result || '').includes('err');
      const shortTs = (ev.timestamp || '').slice(11, 19) || ev.timestamp || '-';
      const statusEl = ok
        ? ''
        : `<span class="status-badge xs ${bad ? 'danger' : 'warn'}">${esc(ev.result || '-')}</span>`;
      return `<div class="activity-item">
        <div class="activity-top">
          <span class="activity-action" title="${esc(ev.action)}">${esc(ev.action)}</span>
          ${statusEl}
        </div>
        <div class="activity-meta">
          <span>${esc(ev.actor || '-')} &rarr; ${esc(ev.target || '-')}</span>
          <span>${esc(shortTs)}</span>
        </div>
      </div>`;
    }).join('');
  }

  function formatRelativeTime(isoStr) {
    if (!isoStr) return 'unknown';
    const ts = Date.parse(isoStr);
    if (!Number.isFinite(ts)) return isoStr;
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 45) return 'just now';
    const min = Math.floor(diffSec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.floor(min / 60);
    if (hr < 24) return `${hr}h ago`;
    const day = Math.floor(hr / 24);
    if (day < 30) return `${day}d ago`;
    return new Date(ts).toLocaleDateString();
  }

  function updateSidebarNodeCapacity() {
    const m = (state.settings && state.settings.master) || {};
    const totalN = state.nodes.length || m.active_nodes || 0;
    const onlineN = state.nodes.filter(n => n.online).length;
    const lbl = $('master-quota-label');
    if (lbl) {
      lbl.textContent = `${onlineN} / ${totalN}`;
    }
    const quotaRow = $('master-quota-row');
    if (quotaRow) {
      quotaRow.title = `Nodes: ${onlineN} online · ${totalN} registered (free, open source, no device limit)`;
    }
  }

  function applyDashboardPrefs() {
    if ($('dash-sort')) $('dash-sort').value = state.dashSort;
    if ($('dash-group')) $('dash-group').value = state.dashGroup;
    if ($('dash-cols')) $('dash-cols').value = state.dashCols;
    const ws = $('dash-workspace');
    if (ws) ws.classList.toggle('activity-hidden', !state.showActivity);
    const actBtn = $('dash-activity-toggle');
    if (actBtn) actBtn.textContent = 'Activity Panel: ' + (state.showActivity ? 'On' : 'Off');
  }
  applyDashboardPrefs();

  function renderNodeCardHtml(n) {
    const id = n.node_id;
    const isSelected = state.selectedNodeId === id;
    const cpu = Math.round(Number(n.cpu_percent) || 0);
    const cpuTone = tone(cpu);
    const ramU = Number(n.ram_used_gb) || 0, ramT = Number(n.ram_total_gb) || 0;
    const ramP = ramT > 0 ? Math.min(100, Math.round((ramU / ramT) * 100)) : 0;
    const ramTone = tone(ramP);
    const gpuPct = Math.round(Number(n.gpu_percent) || 0);
    const gpuTone = tone(gpuPct);
    const gpuTemp = Math.round(Number(n.gpu_temp_c) || 0);
    const gpuTempTone = tone(gpuTemp, 75, 88);
    const cpuTemp = Math.round(Number(n.cpu_temp_c) || 0);
    const cpuTempTone = tone(cpuTemp, 75, 88);
    const hasGpu = (n.gpus && n.gpus.length > 0) || (Number(n.gpu_vram_total_gb) || 0) > 0 || gpuPct > 0;
    const diskSummary = (Number(n.disk_total_gb) || 0) > 0 ? `${Number(n.disk_used_gb).toFixed(1)} / ${Number(n.disk_total_gb).toFixed(1)} GB` : '-';
    const si = n.si_status || {};
    const brOpen = (key) => state.expandedBranches[id + ':' + key] ? ' open' : '';

    const gpuCount = (n.gpus || []).length;
    const diskCount = (n.disks || []).length;
    const maxDiskPct = diskCount ? Math.round(Math.max(...n.disks.map(d => Number(d.percent) || 0))) : 0;
    const maxDiskTone = tone(maxDiskPct);
    const activePorts = (n.network_ports || []).filter(p => p.active).length;
    const totalPorts = (n.network_ports || []).length;

    return `<div class="card node-card${n.online ? '' : ' offline-card'}${isSelected ? ' selected' : ''}" data-node-card="${esc(id)}" tabindex="0">
      <div class="node-head">
        <div style="min-width:0;">
          <div class="node-title-row">
            <span title="${n.online ? 'Online' : 'Offline'}">${statusDotSvg(n.online, n.online ? 'online' : 'offline', n.online ? 'Online' : 'Offline')}</span>
            <div class="node-name">${esc(n.hostname || id)}</div>
          </div>
          <div class="node-meta">${esc(n.role || 'node')} · ${esc(n.ip || '-')} · ${n.online ? ('up ' + esc(formatUptime(n.uptime))) : (`<span title="${esc(n.last_seen || '')}">last seen ${esc(formatRelativeTime(n.last_seen))}</span>`)}</div>
        </div>
        <div class="node-badges">
          ${n.online && cpuTemp > 0 ? `<span class="status-badge xs ${cpuTempTone === 'normal' ? '' : cpuTempTone} mono" title="CPU Temperature">${cpuTemp}°C</span>` : ''}
        </div>
      </div>

      ${n.online ? `
        <div class="node-metrics-3">
          <div class="node-metric-box">
            <div class="node-metric-lbl"><span>CPU</span>${cpuTemp > 0 ? `<span class="mono ${toneTextClass(cpuTempTone)}">${cpuTemp}°C</span>` : ''}</div>
            <div class="node-metric-val ${toneTextClass(cpuTone)}">${cpu}%</div>
            <div class="node-metric-bar ${toneBarClass(cpuTone)}"><i style="width:${cpu}%"></i></div>
          </div>
          <div class="node-metric-box">
            <div class="node-metric-lbl"><span>RAM</span><span class="mono ${toneTextClass(ramTone)}">${ramP}%</span></div>
            <div class="node-metric-val">${ramU.toFixed(1)}<span style="font-size:11px;color:var(--text-3);font-weight:400;"> / ${ramT.toFixed(0)}G</span></div>
            <div class="node-metric-bar ${toneBarClass(ramTone)}"><i style="width:${ramP}%"></i></div>
          </div>
          ${hasGpu ? `
          <div class="node-metric-box" title="${esc(n.gpu_name || 'GPU')}">
            <div class="node-metric-lbl"><span>GPU</span>${gpuTemp > 0 ? `<span class="mono ${toneTextClass(gpuTempTone)}">${gpuTemp}°C</span>` : ''}</div>
            <div class="node-metric-val ${toneTextClass(gpuTone)}">${gpuPct}%</div>
            <div class="node-metric-bar ${toneBarClass(gpuTone)}"><i style="width:${gpuPct}%"></i></div>
          </div>` : `
          <div class="node-metric-box">
            <div class="node-metric-lbl"><span>DISK PEAK</span><span class="mono">${diskCount || 1}d</span></div>
            <div class="node-metric-val ${toneTextClass(maxDiskTone)}">${maxDiskPct}%</div>
            <div class="node-metric-bar ${toneBarClass(maxDiskTone)}"><i style="width:${maxDiskPct}%"></i></div>
          </div>`}
        </div>
        <div class="node-meta-strip">
          <span class="node-meta-chip">${esc(titleCase(n.platform || 'Unknown'))}</span>
          ${hasGpu ? `<span class="node-meta-chip" title="${esc(n.gpu_name || '')}">${esc((n.gpu_name || 'GPU').replace(/^NVIDIA\s+GeForce\s+/i, ''))}</span>` : ''}
          ${diskCount ? `<span class="node-meta-chip ${maxDiskTone === 'normal' ? '' : toneTextClass(maxDiskTone)}">Disk ${maxDiskPct}%</span>` : ''}
          ${totalPorts ? `<span class="node-meta-chip">${activePorts}/${totalPorts} Ports</span>` : ''}
          ${si.ollama_online ? `<span class="node-meta-chip" style="border-color:var(--accent-border);color:var(--accent-bright);">AI · ${si.available_models_count || 0}</span>` : ''}
        </div>
      ` : `
        <div class="offline-metrics-banner">
          <div>
            <div style="font-size:13px;font-weight:600;color:var(--text-3);">Host Offline · <span title="${esc(n.last_seen || '')}">Last seen ${esc(formatRelativeTime(n.last_seen))}</span></div>
            <div style="font-size:12px;color:var(--text-4);margin-top:2px;">No mTLS heartbeat received. Telemetry unavailable until host reconnects.</div>
          </div>
          <div style="display:flex;align-items:baseline;gap:6px;white-space:nowrap;flex-shrink:0;">
            <span style="font-size:11px;font-weight:600;letter-spacing:0.05em;color:var(--text-4);">MAC</span>
            <span class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(n.mac_address || 'None')}</span>
          </div>
        </div>
      `}

      <div class="hw-tree">
        <div class="hw-branch${brOpen('details')}">
          <button class="hw-branch-head" data-branch="${esc(id)}:details">
            <span class="hw-branch-title">${ICONS.chevron}<span>Hardware &amp; System Details</span></span>
            <span class="hw-branch-meta">${esc(titleCase(n.platform || 'unknown'))}${diskCount ? ` · ${diskCount} ${diskCount === 1 ? 'Drive' : 'Drives'}` : ''}</span>
          </button>
          <div class="hw-branch-body">
            <div class="info-kv"><span>Node ID</span><span>${esc(id)}</span></div>
            <div class="info-kv"><span>IP Address</span><span>${esc(n.ip || '-')}</span></div>
            ${n.mac_address ? `<div class="info-kv"><span>MAC Address</span><span>${esc(n.mac_address)}</span></div>` : ''}
            ${n.os_info ? `<div class="info-kv"><span>OS Version</span><span>${esc(n.os_info)}</span></div>` : ''}
            ${n.username ? `<div class="info-kv"><span>Active User</span><span>${esc(n.username)}</span></div>` : ''}
            <div class="info-kv"><span>Root Disk</span><span>${esc(diskSummary)}</span></div>
            <div class="info-kv"><span>Edge AI Runtime</span><span>${si.ollama_online ? `${si.available_models_count || 0} Models (${esc(si.loaded_model || 'Ready')})` : 'Standby'}</span></div>
            ${gpuCount ? n.gpus.map(g => {
              const u = Math.round(Number(g.util_percent) || 0), t = Math.round(Number(g.temp_c) || 0);
              const vt = Number(g.vram_total_gb) || 0, vu = Number(g.vram_used_gb) || 0;
              return `<div class="info-kv"><span>${esc(g.name)}</span><span>${u}% · ${t}°C${vt > 0 ? ` · ${vu.toFixed(1)}/${vt.toFixed(1)}G` : ''}</span></div>`;
            }).join('') : ''}
            ${diskCount ? n.disks.map(d => `<div class="info-kv"><span>Disk ${esc(d.mount)}</span><span>${Number(d.used_gb).toFixed(1)}/${Number(d.total_gb).toFixed(1)} GB (${Math.round(Number(d.percent) || 0)}%)</span></div>`).join('') : ''}
          </div>
        </div>
      </div>

      ${(() => {
        const pp = getActivePendingPower().find(p => p.node_id === id && p.status === 'scheduled');
        if (!pp) return '';
        const refNow = (pp.localOnly || pp.cachedFromServer) ? Math.floor(Date.now() / 1000) : (Math.floor(Date.now() / 1000) - state.serverClockOffsetSec);
        const rem = Math.max(0, Math.round(Number(pp.execute_at_epoch) - refNow));
        const lbl = pp.mode === 'restart' ? 'RESTART' : 'SHUTDOWN';
        const remKey = pp.id ? String(pp.id) : `local:${id}:${pp.mode}`;
        return `<div class="node-power-badge" data-pp-card-id="${esc(remKey)}">
          <span class="mono" style="font-size:12px;color:var(--danger);font-weight:600;">${lbl} IN <span data-pp-rem="${esc(remKey)}">${formatCountdownMmSs(rem)}</span></span>
          <button class="btn btn-xs btn-danger" data-pp-cancel="${pp.id || 0}" data-pp-node="${esc(id)}" data-pp-mode="${esc(pp.mode || '')}">Cancel</button>
        </div>`;
      })()}
      ${(() => {
        const pp = (state.pendingPower || []).find(p => p.node_id === id && p.status === 'scheduled');
        if (!pp) return '';
        const rem = Math.max(0, Math.round(pp.execute_at_epoch - (Math.floor(Date.now() / 1000) - state.serverClockOffsetSec)));
        const lbl = pp.mode === 'restart' ? 'RESTART' : 'SHUTDOWN';
        return `<div class="node-power-badge" data-pp-card-id="${pp.id}">
          <span class="mono" style="font-size:12px;color:var(--danger);font-weight:600;">${lbl} IN <span data-pp-rem="${pp.id}">${formatCountdownMmSs(rem)}</span></span>
          <button class="btn btn-xs btn-danger" data-pp-cancel="${pp.id}" data-pp-node="${esc(id)}">Cancel</button>
        </div>`;
      })()}
      <div class="node-actions">
        ${n.online ? `
          <button class="btn btn-sm" data-nav-con="${esc(id)}">Console</button>
          <button class="btn btn-sm" data-nav-dt="${esc(id)}">Desktop</button>
          <button class="btn btn-sm" data-nav-files="${esc(id)}">Files</button>
          <button class="btn btn-sm" data-nav-sys="${esc(id)}">System</button>
          <div style="margin-left:auto;display:flex;align-items:center;gap:8px;">
            <span class="action-divider" aria-hidden="true"></span>
            <div class="dropdown">
              <button class="btn btn-danger btn-sm" data-power-toggle="${esc(id)}">Power</button>
              <div class="dropdown-menu">
                <button class="dropdown-item" data-power-act="${esc(id)}:lock">Lock Screen...</button>
                <button class="dropdown-item" data-power-act="${esc(id)}:sleep">Sleep...</button>
                <button class="dropdown-item danger" data-power-act="${esc(id)}:restart">Restart...</button>
                <button class="dropdown-item danger" data-power-act="${esc(id)}:shutdown">Shutdown...</button>
                <button class="dropdown-item danger" data-del-node="${esc(id)}">Remove Device...</button>
              </div>
            </div>
          </div>
        ` : `
          <button class="btn btn-primary btn-sm" data-wol-node="${esc(id)}" ${n.mac_address ? '' : 'disabled'}>${n.mac_address ? 'Wake Up' : 'No MAC Recorded'}</button>
          <button class="btn-ghost-danger" style="margin-left:auto;" data-del-node="${esc(id)}">Remove</button>
        `}
      </div>
    </div>`;
  }

  function renderDashboard() {
    applyDashboardPrefs();
    const onlineNodes = state.nodes.filter(n => n.online);
    const totalNodes = state.nodes.length;
    const offlineCount = totalNodes - onlineNodes.length;
    setNavCount('nav-nodes-badge', onlineNodes.length, `${onlineNodes.length} online ${onlineNodes.length === 1 ? 'node' : 'nodes'}`);
    $('cnt-all').textContent = totalNodes;
    $('cnt-online').textContent = onlineNodes.length;
    $('cnt-offline').textContent = offlineCount;
    requestAnimationFrame(() => positionSegThumb('dash-filter-seg', 'dash-filter-thumb'));

    const kpiOnline = $('kpi-online');
    kpiOnline.textContent = `${onlineNodes.length} / ${totalNodes}`;
    kpiOnline.classList.toggle('val-zero', totalNodes === 0);
    kpiOnline.classList.remove('is-warn', 'is-danger');
    kpiOnline.style.color = '';
    const kpiOnlineSub = $('kpi-online-sub');
    kpiOnlineSub.classList.remove('is-warn', 'is-danger');
    if (totalNodes === 0) {
      kpiOnlineSub.textContent = 'No registered nodes';
    } else if (offlineCount > 0) {
      kpiOnlineSub.textContent = `${offlineCount} offline`;
      kpiOnlineSub.classList.add(onlineNodes.length === 0 ? 'is-danger' : 'is-warn');
    } else {
      kpiOnlineSub.textContent = 'All nodes online';
    }
    updateSidebarNodeCapacity();

    const avgCpu = onlineNodes.length
      ? Math.round(onlineNodes.reduce((a, n) => a + (Number(n.cpu_percent) || 0), 0) / onlineNodes.length) : 0;
    const cpuTone = tone(avgCpu);
    const kpiCpu = $('kpi-cpu');
    kpiCpu.textContent = avgCpu + '%';
    kpiCpu.classList.toggle('val-zero', onlineNodes.length === 0);
    kpiCpu.classList.toggle('is-warn', onlineNodes.length > 0 && cpuTone === 'warn');
    kpiCpu.classList.toggle('is-danger', onlineNodes.length > 0 && cpuTone === 'danger');
    kpiCpu.style.color = '';

    const ramUsed = onlineNodes.reduce((a, n) => a + (Number(n.ram_used_gb) || 0), 0);
    const ramTotal = onlineNodes.reduce((a, n) => a + (Number(n.ram_total_gb) || 0), 0);
    const ramPct = ramTotal > 0 ? Math.round((ramUsed / ramTotal) * 100) : 0;
    const ramTone = tone(ramPct);
    const kpiRam = $('kpi-ram');
    kpiRam.textContent = `${ramUsed.toFixed(1)} / ${ramTotal.toFixed(1)} GB`;
    kpiRam.classList.toggle('val-zero', ramTotal === 0);
    kpiRam.classList.toggle('is-warn', ramTotal > 0 && ramTone === 'warn');
    kpiRam.classList.toggle('is-danger', ramTotal > 0 && ramTone === 'danger');
    kpiRam.style.color = '';
    $('kpi-ram-sub').textContent = ramTotal > 0 ? `${ramPct}% allocated` : 'No telemetry';

    const q = state.dashSearch.trim().toLowerCase();
    const filtered = state.nodes.filter(n => {
      const matchQ = !q || (n.hostname || '').toLowerCase().includes(q) || (n.node_id || '').toLowerCase().includes(q) || (n.ip || '').toLowerCase().includes(q) || (n.role || '').toLowerCase().includes(q);
      const matchF = state.dashFilter === 'all' || (state.dashFilter === 'online' && n.online) || (state.dashFilter === 'offline' && !n.online);
      return matchQ && matchF;
    });

    const ramPctOf = (n) => {
      const t = Number(n.ram_total_gb) || 0;
      return t > 0 ? ((Number(n.ram_used_gb) || 0) / t) * 100 : 0;
    };
    filtered.sort((a, b) => {
      if (state.dashSort === 'name') return (a.hostname || a.node_id || '').localeCompare(b.hostname || b.node_id || '');
      if (state.dashSort === 'cpu') return (Number(b.cpu_percent) || 0) - (Number(a.cpu_percent) || 0);
      if (state.dashSort === 'ram') return ramPctOf(b) - ramPctOf(a);
      if (state.dashSort === 'role') {
        const rc = (a.role || 'node').localeCompare(b.role || 'node');
        return rc !== 0 ? rc : (a.hostname || a.node_id || '').localeCompare(b.hostname || b.node_id || '');
      }
      if (a.online !== b.online) return a.online ? -1 : 1;
      return (a.hostname || a.node_id || '').localeCompare(b.hostname || b.node_id || '');
    });

    const host = $('dashboard-nodes');
    const colCls = state.dashCols === 'auto' ? '' : (' cols-' + state.dashCols);
    if (!filtered.length) {
      host.innerHTML = `<div class="card">
        <div style="font-size:15px;font-weight:600;margin-bottom:6px;">No matching nodes</div>
        <div style="font-size:13px;color:var(--text-3);">Start a <span class="mono">mass_node</span> daemon connected to this Master mTLS port or adjust the filter above.</div>
      </div>`;
      return;
    }

    if (state.dashGroup === 'none') {
      host.innerHTML = `<div class="node-grid${colCls}">${filtered.map(renderNodeCardHtml).join('')}</div>`;
      return;
    }

    const groups = new Map();
    filtered.forEach(n => {
      const key = state.dashGroup === 'status'
        ? (n.online ? 'Online' : 'Offline')
        : titleCase(n.role || 'Node');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(n);
    });
    host.innerHTML = Array.from(groups.entries()).map(([label, items]) => `
      <div class="node-group-section">
        <div class="node-group-head">
          <span class="overline">${esc(label)}</span>
          <span class="mono" style="font-size:11.5px;color:var(--text-4);">${items.length}</span>
        </div>
        <div class="node-grid${colCls}">${items.map(renderNodeCardHtml).join('')}</div>
      </div>
    `).join('');
  }

  $('dash-sort').onchange = (e) => {
    state.dashSort = e.target.value;
    try { localStorage.setItem('mass_dash_sort', state.dashSort); } catch (_) {}
    renderDashboard();
  };
  $('dash-group').onchange = (e) => {
    state.dashGroup = e.target.value;
    try { localStorage.setItem('mass_dash_group', state.dashGroup); } catch (_) {}
    renderDashboard();
  };
  $('dash-cols').onchange = (e) => {
    state.dashCols = e.target.value;
    try { localStorage.setItem('mass_dash_cols', state.dashCols); } catch (_) {}
    renderDashboard();
  };
  function toggleRecentActivity() {
    state.showActivity = !state.showActivity;
    try { localStorage.setItem('mass_show_activity', state.showActivity ? '1' : '0'); } catch (_) {}
    applyDashboardPrefs();
  }
  $('dash-activity-toggle').onclick = () => { $('dash-more-menu')?.classList.add('hidden'); toggleRecentActivity(); };
  $('dash-hide-activity').onclick = toggleRecentActivity;
  $('dash-view-btn').onclick = (e) => {
    e.stopPropagation();
    $('dash-more-menu')?.classList.add('hidden');
    const menu = $('dash-view-menu');
    const willOpen = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !willOpen);
    $('dash-view-btn').setAttribute('aria-expanded', String(willOpen));
  };
  $('dash-more-btn').onclick = (e) => {
    e.stopPropagation();
    $('dash-view-menu')?.classList.add('hidden');
    const menu = $('dash-more-menu');
    const willOpen = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !willOpen);
    $('dash-more-btn').setAttribute('aria-expanded', String(willOpen));
  };
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.pop-wrap')) {
      $('dash-view-menu')?.classList.add('hidden');
      $('dash-more-menu')?.classList.add('hidden');
      $('dash-view-btn')?.setAttribute('aria-expanded', 'false');
      $('dash-more-btn')?.setAttribute('aria-expanded', 'false');
    }
  });

  $('dash-search').oninput = (e) => { state.dashSearch = e.target.value; renderDashboard(); };
  $('dash-filter-seg').onclick = (e) => {
    const btn = e.target.closest('.seg-btn');
    if (!btn) return;
    state.dashFilter = btn.dataset.filter;
    $('dash-filter-seg').querySelectorAll('.seg-btn').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
    positionSegThumb('dash-filter-seg', 'dash-filter-thumb');
    renderDashboard();
  };
  $('dash-rescan-mesh').onclick = async () => {
    $('dash-more-menu')?.classList.add('hidden');
    toast('Scanning Master and Edge-Node AI runtimes...');
    await fetchMeshModels();
    toast(`Discovered ${state.models.length} model(s) across the mesh`, state.models.length ? 'ok' : 'warn');
  };

  async function openAddNodeModal() {
    const initialIds = new Set(state.nodes.map(n => n.node_id));
    let timerHandle = null;
    let pollHandle = null;
    let expiresAt = 0;

    const cleanup = () => {
      if (timerHandle) { clearInterval(timerHandle); timerHandle = null; }
      if (pollHandle) { clearInterval(pollHandle); pollHandle = null; }
    };

    const treeResp = await api('/api/rmm/tenants/tree').catch(() => ({ ok: false, data: {} }));
    const tree = (treeResp.ok && treeResp.data) ? treeResp.data : {};
    const orgs = tree.organizations || [{ id: 1, name: 'Default Organization' }];
    const clients = tree.clients || [{ id: 1, org_id: 1, name: 'Default Client' }];
    const sites = tree.sites || [{ id: 1, client_id: 1, name: 'Default Site' }];
    const groups = tree.groups || [{ id: 1, site_id: 1, name: 'Default Group' }];

    const copyText = async (txt, msg) => {
      if (!txt) return;
      try { await navigator.clipboard.writeText(txt); toast(msg, 'ok'); } catch (_) { toast('Copy failed — select manually', 'warn'); }
    };

    const loadActiveTokens = async () => {
      const host = $('join-active-tokens');
      if (!host) return;
      const tr = await api('/api/nodes/join-tokens').catch(() => ({ ok: false }));
      const toks = (tr.ok && tr.data && Array.isArray(tr.data.tokens)) ? tr.data.tokens : [];
      if (!toks.length) {
        host.innerHTML = '<div style="font-size:12px;color:var(--text-3);padding:6px 0;">No active join tokens.</div>';
        return;
      }
      host.innerHTML = toks.map(t => {
        const expStr = t.expires_at ? new Date(t.expires_at * 1000).toLocaleTimeString() : '-';
        const stateLbl = t.revoked ? 'Revoked' : ('Expires ' + expStr);
        return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--divider);font-size:12px;">
          <span class="mono" style="color:var(--text-2);">${esc(t.id)} · C${esc(t.client_id)}/S${esc(t.site_id)}/G${esc(t.group_id)}${t.bound_node_id ? ' · ' + esc(t.bound_node_id) : ''}</span>
          <span style="display:flex;align-items:center;gap:8px;">
            <span style="color:var(--text-3);">${esc(stateLbl)}</span>
            ${t.revoked ? '' : `<button type="button" class="btn btn-xs" data-revoke-jt="${esc(t.id)}">Revoke</button>`}
          </span>
        </div>`;
      }).join('');
      host.querySelectorAll('[data-revoke-jt]').forEach(btn => {
        btn.onclick = async () => {
          const tid = btn.dataset.revokeJt;
          const dr = await api('/api/nodes/join-tokens/' + encodeURIComponent(tid), { method: 'DELETE' });
          if (dr.ok) { toast('Join token revoked', 'ok'); loadActiveTokens(); }
          else toast((dr.data && dr.data.error) || 'Failed to revoke token', 'danger');
        };
      });
    };

    const loadToken = async () => {
      const box = $('join-token-uri');
      if (box) box.value = 'Generating single-use Join Token...';
      const payload = {
        ttl_seconds: Number($('join-ttl-sel')?.value || 600),
        org_id: Number($('join-org-sel')?.value || 1),
        client_id: Number($('join-client-sel')?.value || 1),
        site_id: Number($('join-site-sel')?.value || 1),
        group_id: Number($('join-group-sel')?.value || 1),
        bound_node_id: ($('join-bound-node')?.value || '').trim()
      };
      const r = await api('/api/nodes/join-token', { method: 'POST', body: JSON.stringify(payload) });
      if (!r.ok || !r.data.ok) {
        if (box) box.value = '';
        toast((r.data && r.data.error) || 'Failed to generate Join Token', 'danger');
        return;
      }
      const d = r.data;
      const uri = d.join_uri || '';
      if ($('join-token-uri')) $('join-token-uri').value = uri;
      if ($('join-master-meta')) {
        $('join-master-meta').textContent = `Master ${d.master_ip}:${d.portal_port} (mTLS :${d.mtls_port}) · CA ${(d.ca_sha256 || '').slice(0, 16)}... · Scope O${payload.org_id}/C${payload.client_id}/S${payload.site_id}/G${payload.group_id}`;
      }
      const cmds = d.install_commands || {};
      if ($('join-cmd-linux')) {
        $('join-cmd-linux').textContent = cmds.sh || `./setup_mass_node_v3.bash --join '${uri}'`;
      }
      if ($('join-cmd-win')) {
        $('join-cmd-win').textContent = cmds.powershell || `.\\setup_mass_node_v3.bat --join '${uri}'`;
      }
      expiresAt = Date.now() + (d.expires_in_sec || 600) * 1000;
      const tick = () => {
        const el = $('join-token-ttl');
        if (!el || !$('dialog-backdrop').classList.contains('open')) { cleanup(); return; }
        const rem = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
        const m = String(Math.floor(rem / 60)).padStart(2, '0');
        const s = String(rem % 60).padStart(2, '0');
        el.textContent = rem > 0 ? `Expires in ${m}:${s} (single-use)` : 'Expired — click Regenerate';
        el.style.color = rem <= 60 ? 'var(--warn)' : 'var(--text-3)';
      };
      if (timerHandle) clearInterval(timerHandle);
      tick();
      timerHandle = setInterval(tick, 1000);
      loadActiveTokens();
    };

    const optHtml = (list, labelKey = 'name') => list.map(item => `<option value="${esc(item.id)}">${esc(item[labelKey] || ('#' + item.id))}</option>`).join('');

    openDialog({
      title: 'Add Node — Scoped CSR mTLS Enrollment',
      large: true,
      bodyHtml: `
        <div style="display:flex;flex-direction:column;gap:14px;">
          <div style="font-size:13px;color:var(--text-2);line-height:1.5;">
            Generate a single-use, hashed, tenant-scoped Join Token. The enrolling agent generates its ECDSA P-256 private key locally and sends only a PKCS#10 CSR over CA-pinned TLS 1.3.
          </div>

          <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;padding:10px 0;border-top:1px solid var(--divider);border-bottom:1px solid var(--divider);">
            <label style="font-size:11px;color:var(--text-3);">Organization<select id="join-org-sel" class="input" style="margin-top:4px;font-size:12px;">${optHtml(orgs)}</select></label>
            <label style="font-size:11px;color:var(--text-3);">Client<select id="join-client-sel" class="input" style="margin-top:4px;font-size:12px;">${optHtml(clients)}</select></label>
            <label style="font-size:11px;color:var(--text-3);">Site<select id="join-site-sel" class="input" style="margin-top:4px;font-size:12px;">${optHtml(sites)}</select></label>
            <label style="font-size:11px;color:var(--text-3);">Group<select id="join-group-sel" class="input" style="margin-top:4px;font-size:12px;">${optHtml(groups)}</select></label>
            <label style="font-size:11px;color:var(--text-3);grid-column:span 2;">Bind Node ID (optional)<input id="join-bound-node" class="input mono" placeholder="e.g. rack-srv-01" style="margin-top:4px;font-size:12px;"></label>
            <label style="font-size:11px;color:var(--text-3);">TTL<select id="join-ttl-sel" class="input" style="margin-top:4px;font-size:12px;"><option value="600">10 min</option><option value="1800">30 min</option><option value="3600">60 min</option></select></label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" id="join-regen-uri" style="width:100%;">Generate Token</button></div>
          </div>

          <div style="padding:4px 0 12px 0;border-bottom:1px solid var(--divider);">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
              <span class="overline">Single-Use Join Token</span>
              <span id="join-token-ttl" class="mono" style="font-size:11.5px;color:var(--text-3);">Generating...</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <input id="join-token-uri" class="input mono" readonly value="Generating..." style="font-size:12px;">
              <button class="btn btn-primary btn-sm" id="join-copy-uri" style="white-space:nowrap;">Copy URI</button>
            </div>
            <div id="join-master-meta" class="mono" style="font-size:11.5px;color:var(--text-3);margin-top:8px;"></div>
          </div>

          <div style="display:flex;flex-direction:column;gap:8px;padding-bottom:12px;border-bottom:1px solid var(--divider);">
            <div class="overline">1-Line Install Commands (SHA-256 Verified)</div>
            <div style="font-size:11.5px;color:var(--text-3);">Linux / Raspberry Pi (sh):</div>
            <div style="display:flex;gap:6px;align-items:center;">
              <code id="join-cmd-linux" class="mono" style="font-size:11px;color:var(--text);padding:4px 0;border-bottom:1px solid var(--divider);flex:1;overflow-x:auto;white-space:nowrap;">...</code>
              <button class="btn btn-xs" id="join-copy-linux">Copy</button>
            </div>
            <div style="font-size:11.5px;color:var(--text-3);">Windows (PowerShell):</div>
            <div style="display:flex;gap:6px;align-items:center;">
              <code id="join-cmd-win" class="mono" style="font-size:11px;color:var(--text);padding:4px 0;border-bottom:1px solid var(--divider);flex:1;overflow-x:auto;white-space:nowrap;">...</code>
              <button class="btn btn-xs" id="join-copy-win">Copy</button>
            </div>
          </div>

          <div>
            <div class="overline" style="margin-bottom:4px;">Active Join Tokens</div>
            <div id="join-active-tokens" style="max-height:110px;overflow-y:auto;"></div>
          </div>

          <div id="join-live-status" style="display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text-3);padding:6px 0;">
            ${statusDotSvg(false)} <span>Waiting for new node enrollment...</span>
          </div>
        </div>
      `,
      buttons: [{ label: 'Done', cls: 'btn-primary', onClick: (close) => { cleanup(); close(); } }]
    });

    await loadToken();
    if ($('join-copy-uri')) $('join-copy-uri').onclick = () => copyText($('join-token-uri').value, 'Join Token copied');
    if ($('join-regen-uri')) $('join-regen-uri').onclick = () => loadToken();
    if ($('join-copy-linux')) $('join-copy-linux').onclick = () => copyText($('join-cmd-linux').textContent, 'Linux command copied');
    if ($('join-copy-win')) $('join-copy-win').onclick = () => copyText($('join-cmd-win').textContent, 'Windows command copied');

    pollHandle = setInterval(async () => {
      const liveEl = $('join-live-status');
      if (!liveEl || !$('dialog-backdrop').classList.contains('open')) { cleanup(); return; }
      await fetchNodes();
      const joined = state.nodes.find(n => !initialIds.has(n.node_id) && n.status === 'online');
      if (joined) {
        liveEl.style.borderColor = 'var(--cream)';
        liveEl.style.color = 'var(--cream)';
        liveEl.innerHTML = `${statusDotSvg(true)} <span><strong>${esc(joined.node_id)}</strong> (${esc(joined.ip || '')}) enrolled and connected via mTLS.</span>`;
        cleanup();
      }
    }, 3000);
  }
  $('dash-add-node').onclick = openAddNodeModal;
  $('dash-open-audit').onclick = () => switchView('settings');

  $('dashboard-nodes').onclick = async (e) => {
    const card = e.target.closest('[data-node-card]');
    if (card && card.dataset.nodeCard !== state.selectedNodeId) {
      state.selectedNodeId = card.dataset.nodeCard;
      document.querySelectorAll('.node-card').forEach(c => c.classList.toggle('selected', c.dataset.nodeCard === state.selectedNodeId));
    }
    const br = e.target.closest('[data-branch]');
    if (br) {
      const k = br.dataset.branch;
      state.expandedBranches[k] = !state.expandedBranches[k];
      br.closest('.hw-branch').classList.toggle('open', state.expandedBranches[k]);
      return;
    }
    const navCon = e.target.closest('[data-nav-con]');
    if (navCon) { activeConsoleTab().nodeId = navCon.dataset.navCon; $('con-node').value = navCon.dataset.navCon; switchView('console'); renderConsoleTabs(); return; }
    const navDt = e.target.closest('[data-nav-dt]');
    if (navDt) { openNodeDesktop(navDt.dataset.navDt); return; }
    const navFiles = e.target.closest('[data-nav-files]');
    if (navFiles) { state.files.nodeId = navFiles.dataset.navFiles; state.files.path = ''; $('files-node').value = state.files.nodeId; switchView('files'); browseFiles(''); return; }
    const navSys = e.target.closest('[data-nav-sys]');
    if (navSys) { state.system.nodeId = navSys.dataset.navSys; $('sys-node').value = state.system.nodeId; switchView('system'); return; }
    const pToggle = e.target.closest('[data-power-toggle]');
    if (pToggle) {
      const dd = pToggle.closest('.dropdown');
      const wasOpen = dd.classList.contains('open');
      document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open'));
      if (!wasOpen) dd.classList.add('open');
      return;
    }
    const pAct = e.target.closest('[data-power-act]');
    if (pAct) {
      document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open'));
      const [nodeId, mode] = pAct.dataset.powerAct.split(':');
      const isDelayed = (mode === 'shutdown' || mode === 'restart');
      const useSlide = (typeof getMainSettings === 'function') ? getMainSettings().slidePower : true;
      const defaultGrace = (typeof getMainSettings === 'function') ? (Number(getMainSettings().powerGraceSec) || 15) : 30;
      const slideLabel = mode === 'restart' ? 'slide to restart' : mode === 'sleep' ? 'slide to sleep' : 'slide to power off';
      openDialog({
        title: `Confirm ${titleCase(mode)} — ${nodeId}`,
        bodyHtml: `<p style="color:var(--muted);">Send <strong style="color:var(--danger)">${esc(mode.toUpperCase())}</strong> to <span class="mono" style="color:var(--text)">${esc(nodeId)}</span>?${isDelayed ? ' A cancel countdown banner will remain active until execution.' : ' This immediately affects the remote host.'}</p>${isDelayed ? `<div style="margin-top:12px;"><label class="field-label" for="dlg-power-delay">Countdown Delay (seconds, cancellable)</label><input id="dlg-power-delay" type="number" class="input mono" min="5" max="3600" value="${defaultGrace}"></div>` : ''}${useSlide ? `<div class="slide-power-wrap" style="margin-top:16px;"><div class="slide-power-track" id="dlg-slide-track"><div class="slide-power-knob" id="dlg-slide-knob" title="Drag right to confirm"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg></div><span class="slide-power-label">${slideLabel}</span></div></div>` : ''}`,
        buttons: useSlide
          ? [{ label: 'Cancel' }]
          : [
              { label: 'Cancel' },
              { label: `Confirm ${titleCase(mode)}`, cls: 'btn-danger-solid', onClick: async (close) => {
                const dsec = isDelayed ? Math.max(5, Math.min(3600, Number($('dlg-power-delay')?.value) || defaultGrace)) : 0;
                close();
                await sendPowerCommand(nodeId, mode, dsec);
              }}
            ]
      });
      if (useSlide) {
        const track = $('dlg-slide-track');
        const knob = $('dlg-slide-knob');
        if (track && knob) {
          let dragging = false, startX = 0, curX = 0, maxX = 0;
          const onMove = (ev) => {
            if (!dragging) return;
            const clientX = ev.touches ? ev.touches[0].clientX : ev.clientX;
            curX = Math.max(0, Math.min(maxX, clientX - startX));
            knob.style.transform = `translate3d(${curX.toFixed(1)}px, 0, 0)`;
          };
          const onUp = async () => {
            if (!dragging) return;
            dragging = false;
            knob.classList.remove('dragging');
            window.removeEventListener('pointermove', onMove);
            window.removeEventListener('pointerup', onUp);
            window.removeEventListener('pointercancel', onUp);
            if (maxX > 0 && curX >= maxX * 0.82) {
              knob.style.transform = `translate3d(${maxX.toFixed(1)}px, 0, 0)`;
              const dsec = isDelayed ? Math.max(5, Math.min(3600, Number($('dlg-power-delay')?.value) || defaultGrace)) : 0;
              $('dialog-backdrop')?.classList.remove('open');
              await sendPowerCommand(nodeId, mode, dsec);
            } else {
              curX = 0;
              knob.style.transform = 'translate3d(0px, 0, 0)';
            }
          };
          knob.onpointerdown = (ev) => {
            ev.preventDefault();
            dragging = true;
            const gap = parseFloat(getComputedStyle(track).paddingLeft) || 1.33;
            maxX = Math.max(1, track.clientWidth - knob.offsetWidth - gap * 2);
            startX = ev.clientX - curX;
            knob.classList.add('dragging');
            knob.setPointerCapture?.(ev.pointerId);
            window.addEventListener('pointermove', onMove);
            window.addEventListener('pointerup', onUp);
            window.addEventListener('pointercancel', onUp);
          };
        }
      }
      return;
    }
    const wolBtn = e.target.closest('[data-wol-node]');
    if (wolBtn) {
      const nodeId = wolBtn.dataset.wolNode;
      const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'wol.wake', params: {} }) });
      if (r.ok && r.data.ok) { toast(r.data.summary || 'Wake-on-LAN sent', 'ok'); fetchAudit(); }
      else toast(r.data.error || 'Wake-on-LAN failed', 'danger');
      return;
    }
    const delBtn = e.target.closest('[data-del-node]');
    if (delBtn) {
      document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open'));
      const nodeId = delBtn.dataset.delNode;
      openDialog({
        title: `Remove Device — ${nodeId}`,
        bodyHtml: `<p style="color:var(--muted);">Remove <span class="mono" style="color:var(--text)">${esc(nodeId)}</span> from the Master registry?</p>`,
        buttons: [
          { label: 'Cancel' },
          { label: 'Remove Device', cls: 'btn-danger-solid', onClick: async (close) => {
            close();
            const r = await api('/api/nodes/delete', { method: 'POST', body: JSON.stringify({ node_id: nodeId }) });
            if (r.ok && r.data.ok) { toast(`Removed ${nodeId}`, 'ok'); fetchNodes(); fetchAudit(); }
            else toast(r.data.error || 'Failed to remove node', 'danger');
          }}
        ]
      });
    }
  };
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.dropdown')) document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open'));
  });

  async function sendPowerCommand(nodeId, mode, delaySec = 30) {
    const isDelayed = (mode === 'shutdown' || mode === 'restart');
    const params = isDelayed ? { mode, delay_sec: Math.max(5, Number(delaySec) || 30) } : { mode };
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'power.control', params }) });
    if (r.status === 202 || r.data?.requires_approval || r.data?.status === 'awaiting_approval') {
      toast(`Power '${mode}' queued for operator approval on ${nodeId}`, 'warn');
      fetchApprovals().catch(() => {});
      fetchAudit().catch(() => {});
      return;
    }
    if (r.ok && r.data.ok) {
      toast(`Power '${mode}' dispatched to ${nodeId}`, 'ok');
      if (isDelayed) {
        const effDelay = Number(r.data?.data?.delay_sec) || params.delay_sec || 30;
        recordLocalPendingPower(nodeId, mode, effDelay, 'dashboard', 'operator');
      } else if (mode === 'cancel') {
        clearPowerForNode(nodeId);
      }
      fetchPendingPower().catch(() => {});
      fetchAudit().catch(() => {});
    } else {
      toast((r.data && r.data.error) || `Power '${mode}' failed`, 'danger');
    }
  }


  function openNodeDesktop(nodeId) { state.desktop.nodeId = nodeId; $('dt-node').value = nodeId; switchView('desktop'); startDesktopStream(); }

  async function refreshDesktopMonitors() {
    const nodeId = $('dt-node').value || state.desktop.nodeId;
    if (!nodeId) return;
    state.desktop.nodeId = nodeId;
    const r = await api('/api/desktop/monitors?node_id=' + encodeURIComponent(nodeId));
    const sel = $('dt-monitor');
    if (r.ok && r.data.monitors && r.data.monitors.length) {
      state.desktop.monitors = r.data.monitors;
      sel.innerHTML = r.data.monitors.map(m => `<option value="${Number(m.index)}">Monitor ${Number(m.index) + 1} (${Number(m.width)}x${Number(m.height)})${m.primary ? ' · Primary' : ''}</option>`).join('');
      if (state.desktop.monitor >= r.data.monitors.length) state.desktop.monitor = 0;
      sel.value = String(state.desktop.monitor);
    } else {
      sel.innerHTML = '<option value="0">Monitor 1 (Primary)</option>';
      state.desktop.monitor = 0;
    }
  }

  function stopDesktopStream() {
    state.desktop.connected = false;
    if (state.desktop.pollTimer) { clearTimeout(state.desktop.pollTimer); state.desktop.pollTimer = null; }
    $('dt-img').src = ''; $('dt-img').classList.add('hidden');
    $('dt-empty').classList.remove('hidden');
    $('dt-connect-btn').textContent = 'Connect';
    $('dt-connect-btn').className = 'btn btn-primary btn-sm';
    $('dt-status-badge').textContent = 'Disconnected';
  }

  function startDesktopStream() {
    const nodeId = $('dt-node').value;
    if (!nodeId) return toast('Select a node first', 'warn');
    stopDesktopStream();
    state.desktop.nodeId = nodeId;
    state.desktop.monitor = Number($('dt-monitor').value) || 0;
    state.desktop.mode = $('dt-mode').value;
    state.desktop.fps = Number($('dt-fps').value) || 30;
    state.desktop.quality = Number($('dt-quality').value) || 78;
    state.desktop.scale = Number($('dt-scale').value) || 0;
    state.desktop.connected = true;
    $('dt-connect-btn').textContent = 'Disconnect';
    $('dt-connect-btn').className = 'btn btn-danger btn-sm';
    $('dt-empty').classList.add('hidden');
    const img = $('dt-img');
    img.classList.remove('hidden');

    if (state.desktop.mode === 'mjpeg') {
      const qs = new URLSearchParams({
        node_id: nodeId, fps: String(state.desktop.fps), quality: String(state.desktop.quality),
        scale: String(state.desktop.scale), monitor: String(state.desktop.monitor), _t: String(Date.now())
      });
      $('dt-status-badge').textContent = `MJPEG Live · ${nodeId} · Monitor ${state.desktop.monitor + 1} · ${state.desktop.fps} FPS`;
      img.onerror = () => {
        if (!state.desktop.connected) return;
        $('dt-status-badge').textContent = 'MJPEG interrupted — falling back to Frame Polling...';
        state.desktop.mode = 'frame'; $('dt-mode').value = 'frame';
        pollDesktopFrame();
      };
      img.src = '/api/desktop/stream?' + qs.toString();
    } else pollDesktopFrame();
  }

  async function pollDesktopFrame() {
    if (!state.desktop.connected || state.desktop.mode !== 'frame') return;
    const t0 = performance.now();
    try {
      const qs = new URLSearchParams({ node_id: state.desktop.nodeId, quality: String(state.desktop.quality), monitor: String(state.desktop.monitor) });
      const r = await api('/api/node/screenshot?' + qs.toString());
      if (!state.desktop.connected) return;
      if (r.ok && r.data.frame_b64) {
        $('dt-img').src = 'data:image/jpeg;base64,' + r.data.frame_b64;
        $('dt-status-badge').textContent = `Frame Mode · ${state.desktop.nodeId} · ${r.data.width || '?'}x${r.data.height || '?'} · ${Math.max(1, Math.round(performance.now() - t0))}ms`;
      } else $('dt-status-badge').textContent = 'Frame error: ' + (r.data.error || r.status);
    } catch (e) { $('dt-status-badge').textContent = 'Frame error: ' + e.message; }
    state.desktop.pollTimer = setTimeout(pollDesktopFrame, Math.max(60, Math.round(1000 / Math.min(state.desktop.fps, 15))));
  }

  function getNormCoords(e) {
    const rect = $('dt-img').getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    return { x_norm: Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)), y_norm: Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height)) };
  }
  function sendDesktopInput(payload) {
    if (!state.desktop.nodeId) return;
    api('/api/desktop/input', { method: 'POST', body: JSON.stringify(Object.assign({ target_node_id: state.desktop.nodeId, monitor: state.desktop.monitor }, payload)) }).catch(() => {});
  }

  $('dt-connect-btn').onclick = () => state.desktop.connected ? stopDesktopStream() : startDesktopStream();
  $('dt-empty-connect').onclick = startDesktopStream;
  $('dt-node').onchange = async () => { state.desktop.nodeId = $('dt-node').value; await refreshDesktopMonitors(); if (state.desktop.connected) startDesktopStream(); };
  $('dt-monitor').onchange = () => { state.desktop.monitor = Number($('dt-monitor').value) || 0; scheduleSaveUiState(); if (state.desktop.connected) startDesktopStream(); };
  ['dt-mode', 'dt-fps', 'dt-quality', 'dt-scale'].forEach(id => {
    $(id).onchange = () => {
      state.desktop.mode = $('dt-mode').value;
      state.desktop.fps = Number($('dt-fps').value) || 30;
      state.desktop.quality = Number($('dt-quality').value) || 78;
      state.desktop.scale = Number($('dt-scale').value) || 0;
      scheduleSaveUiState();
      if (state.desktop.connected) startDesktopStream();
    };
  });
  $('dt-fit-btn').onclick = () => { state.desktop.actualSize = !state.desktop.actualSize; $('dt-stage').classList.toggle('actual-size', state.desktop.actualSize); $('dt-fit-btn').textContent = state.desktop.actualSize ? '1:1' : 'Fit'; };
  $('dt-kbd-btn').onclick = () => {
    state.desktop.captureKeys = !state.desktop.captureKeys;
    $('dt-stage').classList.toggle('kbd-active', state.desktop.captureKeys);
    $('dt-kbd-btn').textContent = 'Capture Keys: ' + (state.desktop.captureKeys ? 'On' : 'Off');
    $('dt-kbd-btn').className = state.desktop.captureKeys ? 'btn btn-accent btn-sm' : 'btn btn-sm';
    if (state.desktop.captureKeys) $('dt-stage').focus();
  };
  $('dt-fs-btn').onclick = () => { if (!document.fullscreenElement) $('dt-stage').requestFullscreen?.(); else document.exitFullscreen?.(); };
  $('dt-clip-btn').onclick = async () => {
    const nodeId = $('dt-node').value;
    if (!nodeId) return;
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'clipboard.get', params: {} }) });
    const remoteText = (r.ok && r.data.ok) ? (r.data.output || r.data.data?.text || '') : '';
    openDialog({
      title: `Remote Clipboard — ${nodeId}`,
      bodyHtml: `<label class="field-label">Clipboard Text</label><textarea id="clip-modal-txt" class="textarea" style="min-height:130px;">${esc(remoteText)}</textarea>`,
      buttons: [
        { label: 'Copy Local', onClick: () => { navigator.clipboard?.writeText($('clip-modal-txt').value); toast('Copied to local clipboard', 'ok'); } },
        { label: 'Push to Remote', cls: 'btn-primary', onClick: async (close) => {
          const sr = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'clipboard.set', params: { text: $('clip-modal-txt').value } }) });
          if (sr.ok && sr.data.ok) { toast('Remote clipboard updated', 'ok'); close(); } else toast(sr.data.error || 'Failed', 'danger');
        }}
      ]
    });
  };
  document.querySelectorAll('[data-dt-key]').forEach(btn => { btn.onclick = () => sendDesktopInput({ type: 'key', key: btn.dataset.dtKey }); });
  $('dt-type-send').onclick = () => { const txt = $('dt-type-input').value; if (!txt) return; sendDesktopInput({ type: 'text', text: txt }); $('dt-type-input').value = ''; };
  $('dt-type-input').onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); $('dt-type-send').click(); } };

  const dtImg = $('dt-img');
  let downPos = null;
  dtImg.addEventListener('contextmenu', (e) => { e.preventDefault(); const c = getNormCoords(e); if (c) sendDesktopInput({ type: 'right_click', x_norm: c.x_norm, y_norm: c.y_norm, button: 3 }); });
  dtImg.addEventListener('dblclick', (e) => { e.preventDefault(); const c = getNormCoords(e); if (c) sendDesktopInput({ type: 'double_click', x_norm: c.x_norm, y_norm: c.y_norm, button: 1 }); });
  dtImg.addEventListener('mousedown', (e) => { if (e.button !== 0) return; $('dt-stage').focus(); const c = getNormCoords(e); if (c) downPos = { x: e.clientX, y: e.clientY, norm: c, dragged: false }; });
  window.addEventListener('mousemove', (e) => {
    if (!downPos) return;
    const dist = Math.hypot(e.clientX - downPos.x, e.clientY - downPos.y), now = performance.now();
    if (!downPos.dragged && dist > 6) { downPos.dragged = true; sendDesktopInput({ type: 'drag_start', x_norm: downPos.norm.x_norm, y_norm: downPos.norm.y_norm, button: 1 }); }
    if (downPos.dragged && now - state.desktop.lastMoveTs > 45) { state.desktop.lastMoveTs = now; const c = getNormCoords(e); if (c) sendDesktopInput({ type: 'drag_move', x_norm: c.x_norm, y_norm: c.y_norm, button: 1 }); }
  });
  window.addEventListener('mouseup', (e) => {
    if (!downPos || e.button !== 0) return;
    const c = getNormCoords(e) || downPos.norm;
    sendDesktopInput({ type: downPos.dragged ? 'drag_end' : 'click', x_norm: c.x_norm, y_norm: c.y_norm, button: 1 });
    downPos = null;
  });
  dtImg.addEventListener('wheel', (e) => { e.preventDefault(); const c = getNormCoords(e); if (c) sendDesktopInput({ type: 'scroll', x_norm: c.x_norm, y_norm: c.y_norm, delta_y: e.deltaY < 0 ? 3 : -3 }); }, { passive: false });
  $('dt-stage').addEventListener('keydown', (e) => {
    if (!state.desktop.captureKeys || !state.desktop.connected || ['Control', 'Shift', 'Alt', 'Meta'].includes(e.key)) return;
    e.preventDefault();
    if (e.ctrlKey && ['c', 'v', 'a'].includes(e.key.toLowerCase())) { sendDesktopInput({ type: 'key', key: 'Ctrl+' + e.key.toUpperCase() }); return; }
    if (e.altKey && e.key === 'Tab') { sendDesktopInput({ type: 'key', key: 'Alt+Tab' }); return; }
    const map = { Enter: 'Enter', Backspace: 'Backspace', Tab: 'Tab', Escape: 'Escape', ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right', Delete: 'Delete', Home: 'Home', End: 'End', ' ': 'Space', Meta: 'Super' };
    if (map[e.key]) sendDesktopInput({ type: 'key', key: map[e.key] });
    else if (e.key.length === 1) sendDesktopInput({ type: 'text', text: e.key });
  });


  function activeConsoleTab() { return state.consoleTabs.find(t => t.id === state.activeConsoleTabId) || state.consoleTabs[0]; }
  function renderConsoleTabs() {
    $('console-tabs').innerHTML = state.consoleTabs.map(t => `<button class="shell-tab ${t.id === state.activeConsoleTabId ? 'active' : ''}" data-tab-id="${esc(t.id)}">
      <span>${esc(t.title)}</span>${state.consoleTabs.length > 1 ? `<span class="shell-tab-x" data-close-tab="${esc(t.id)}">&times;</span>` : ''}</button>`).join('') + `<button class="shell-tab" id="con-add-tab">+ New Tab</button>`;
    const tab = activeConsoleTab();
    $('con-node').value = tab.nodeId || primaryNodeId();
    $('con-cwd').textContent = tab.cwd || '~';
    renderConsoleOutput();
  }
  function renderConsoleOutput(preserveScroll = false) {
    const tab = activeConsoleTab(), box = $('con-output');
    box.innerHTML = tab.lines.length ? tab.lines.map(l => `<div class="term-${l.kind}">${esc(l.text)}</div>`).join('')
      : `<div class="term-sys">Persistent shell session ready on ${esc(tab.nodeId || 'unassigned node')}. Commands execute over mTLS with ECDSA P-256 origin signatures.</div>`;
    if (preserveScroll) restoreScrollPos(box, 'con-out:' + tab.id);
    else box.scrollTop = box.scrollHeight;
    $('con-sudo-bar').classList.toggle('hidden', !tab.pendingSudo);
    if (tab.pendingSudo) { $('con-sudo-label').textContent = tab.sudoPrompt || '[sudo] password required:'; $('con-sudo-input').focus(); }
  }
  async function executeConsoleCommand(cmd, sudoPassword) {
    const tab = activeConsoleTab(), nodeId = $('con-node').value || tab.nodeId;
    if (!nodeId) return toast('Select a node first', 'warn');
    tab.nodeId = nodeId;
    if (!sudoPassword) { tab.lines.push({ kind: 'cmd', text: `${nodeId}:${tab.cwd}$ ${cmd}` }); tab.history.push(cmd); tab.histIdx = tab.history.length; }
    renderConsoleOutput();
    const payload = { target_node_id: nodeId, command: cmd };
    if (sudoPassword) payload.sudo_password = sudoPassword;
    try {
      const r = await api('/api/console/exec', { method: 'POST', body: JSON.stringify(payload) });
      if (r.data.requires_password) { tab.pendingSudo = cmd; tab.sudoPrompt = r.data.prompt || '[sudo] password:'; if (r.data.cwd) tab.cwd = r.data.cwd; }
      else if (r.ok) {
        tab.pendingSudo = null; if (r.data.cwd) tab.cwd = r.data.cwd;
        if (r.data.output) tab.lines.push({ kind: 'out', text: r.data.output });
        if (r.data.exit_code && r.data.exit_code !== 0) tab.lines.push({ kind: 'err', text: `[exit code ${r.data.exit_code}]` });
      } else { tab.pendingSudo = null; tab.lines.push({ kind: 'err', text: r.data.error || `HTTP ${r.status}` }); }
    } catch (e) { tab.pendingSudo = null; tab.lines.push({ kind: 'err', text: e.message }); }
    $('con-cwd').textContent = tab.cwd || '~';
    renderConsoleOutput(); scheduleSaveUiState(); fetchAudit().catch(() => {});
  }
  $('console-tabs').onclick = (e) => {
    const cx = e.target.closest('[data-close-tab]');
    if (cx) { e.stopPropagation(); const cid = cx.dataset.closeTab; state.consoleTabs = state.consoleTabs.filter(t => t.id !== cid); if (state.activeConsoleTabId === cid) state.activeConsoleTabId = state.consoleTabs[0].id; renderConsoleTabs(); return; }
    if (e.target.closest('#con-add-tab')) { const id = 't' + state.nextConsoleSeq++; state.consoleTabs.push({ id, title: 'Session ' + (state.nextConsoleSeq - 1), nodeId: primaryNodeId(), cwd: '~', lines: [], history: [], histIdx: -1, pendingSudo: null, sudoPrompt: '' }); state.activeConsoleTabId = id; renderConsoleTabs(); return; }
    const tb = e.target.closest('[data-tab-id]');
    if (tb) { state.activeConsoleTabId = tb.dataset.tabId; renderConsoleTabs(); }
  };
  $('con-node').onchange = () => { activeConsoleTab().nodeId = $('con-node').value; renderConsoleOutput(); };
  $('con-run-btn').onclick = () => { const cmd = $('con-input').value.trim(); if (!cmd) return; $('con-input').value = ''; executeConsoleCommand(cmd); };
  $('con-input').onkeydown = (e) => {
    const tab = activeConsoleTab();
    if (e.key === 'Enter') { e.preventDefault(); $('con-run-btn').click(); }
    else if (e.key === 'ArrowUp' && tab.history.length) { e.preventDefault(); tab.histIdx = Math.max(0, tab.histIdx - 1); $('con-input').value = tab.history[tab.histIdx] || ''; }
    else if (e.key === 'ArrowDown' && tab.history.length) { e.preventDefault(); tab.histIdx = Math.min(tab.history.length, tab.histIdx + 1); $('con-input').value = tab.history[tab.histIdx] || ''; }
  };
  $('con-sudo-send').onclick = () => { const t = activeConsoleTab(), pw = $('con-sudo-input').value; $('con-sudo-input').value = ''; if (t.pendingSudo) executeConsoleCommand(t.pendingSudo, pw); };
  $('con-sudo-cancel').onclick = () => { activeConsoleTab().pendingSudo = null; $('con-sudo-input').value = ''; renderConsoleOutput(); };
  $('con-clear-btn').onclick = () => { activeConsoleTab().lines = []; renderConsoleOutput(); };
  $('con-copy-btn').onclick = () => { navigator.clipboard?.writeText(activeConsoleTab().lines.map(l => l.text).join('\n')); toast('Console output copied', 'ok'); };
  $('con-quick-toggle').onclick = () => $('con-quick-strip').classList.toggle('hidden');
  $('con-quick-strip').innerHTML = QUICK_COMMANDS.map(c => `<button class="chip" data-qcmd="${esc(c)}">${esc(c)}</button>`).join('');
  $('con-quick-strip').onclick = (e) => { const b = e.target.closest('[data-qcmd]'); if (b) executeConsoleCommand(b.dataset.qcmd); };


  function joinRemotePath(dir, name) {
    if (!dir) return name;
    const sep = (dir.includes('\\') || (dir.length >= 2 && dir[1] === ':')) ? '\\' : '/';
    return dir.endsWith(sep) ? dir + name : dir + sep + name;
  }
  function buildBreadcrumbs(fullPath) {
    if (!fullPath) return [];
    const segs = [];
    if (fullPath.includes('\\') || (fullPath.length >= 2 && fullPath[1] === ':')) {
      const norm = fullPath.replace(/\\+$/, '');
      if (norm.length >= 2 && norm[1] === ':') {
        segs.push({ label: norm.slice(0, 2), path: norm.slice(0, 2) + '\\' });
        const rest = norm.slice(2).replace(/^\\+/, '');
        if (rest) { let acc = norm.slice(0, 2); rest.split('\\').filter(Boolean).forEach(p => { acc += '\\' + p; segs.push({ label: p, path: acc }); }); }
      } else segs.push({ label: fullPath, path: fullPath });
    } else {
      segs.push({ label: '/', path: '/' });
      let acc = '';
      fullPath.split('/').filter(Boolean).forEach(p => { acc += '/' + p; segs.push({ label: p, path: acc }); });
    }
    return segs;
  }
  async function browseFiles(path) {
    const nodeId = $('files-node').value || state.files.nodeId;
    if (!nodeId) return;
    state.files.nodeId = nodeId;
    $('files-tbody').innerHTML = `<tr><td colspan="4" class="mono" style="color:var(--muted);padding:20px;">Loading directory...</td></tr>`;
    const r = await api('/api/files/list', { method: 'POST', body: JSON.stringify({ node_id: nodeId, path: path || '', include_roots: !path || !state.files.roots.length }) });
    if (!r.ok || !r.data.ok) { $('files-tbody').innerHTML = `<tr><td colspan="4" class="mono" style="color:var(--danger);padding:20px;">${esc(r.data.error || `HTTP ${r.status}`)}</td></tr>`; return; }
    if (r.data.roots && r.data.roots.length) state.files.roots = r.data.roots;
    state.files.path = r.data.path || ''; state.files.parentPath = r.data.parent_path || ''; state.files.entries = r.data.entries || [];
    $('files-jump').value = state.files.path;
    renderFiles();
    scheduleSaveUiState();
  }
  function renderFiles() {
    $('files-roots').innerHTML = (state.files.roots || []).map(rt => {
      const active = (rt.path || '').toLowerCase() === (state.files.path || '').toLowerCase();
      return `<button class="chip ${active ? 'active' : ''}" data-root-path="${esc(rt.path)}">${ICONS.folder}<span>${esc(rt.label || rt.path)}</span></button>`;
    }).join('');
    const crumbs = buildBreadcrumbs(state.files.path);
    $('files-crumbs').innerHTML = crumbs.length
      ? crumbs.map((c, i) => `<button class="crumb-btn ${i === crumbs.length - 1 ? 'current' : ''}" data-crumb="${esc(c.path)}">${esc(c.label)}</button>${i < crumbs.length - 1 ? '<span style="color:#4B5563">/</span>' : ''}`).join('')
      : '<span style="color:var(--muted)">Select a root drive</span>';
    $('files-up-btn').disabled = !state.files.parentPath;

    const q = state.files.filter.trim().toLowerCase();
    let list = state.files.entries.filter(it => !q || (it.name || '').toLowerCase().includes(q));
    list.sort((a, b) => {
      if (!!a.is_dir !== !!b.is_dir) return a.is_dir ? -1 : 1;
      if (state.files.sort === 'size') return (b.size || 0) - (a.size || 0) || a.name.localeCompare(b.name);
      if (state.files.sort === 'type') {
        const ea = a.is_dir ? '' : (a.name.includes('.') ? a.name.split('.').pop().toLowerCase() : '');
        const eb = b.is_dir ? '' : (b.name.includes('.') ? b.name.split('.').pop().toLowerCase() : '');
        return ea.localeCompare(eb) || a.name.localeCompare(b.name);
      }
      return a.name.localeCompare(b.name);
    });
    $('files-tbody').innerHTML = list.length ? list.map(it => {
      const ext = it.is_dir ? 'DIR' : (it.name.includes('.') ? it.name.split('.').pop().slice(0, 5) : 'FILE');
      return `<tr>
        <td><button class="file-name-btn" data-open-entry="${esc(it.path)}" data-is-dir="${it.is_dir ? '1' : '0'}"><span class="type-tag ${it.is_dir ? 'dir' : ''}">${esc(ext)}</span><span>${esc(it.name)}</span></button></td>
        <td class="mono" style="color:var(--muted)">${it.is_dir ? '-' : formatBytes(it.size)}</td>
        <td class="mono" style="color:var(--muted)">${formatEpoch(it.modified_epoch)}</td>
        <td style="text-align:right;white-space:nowrap;">
          ${!it.is_dir ? `<button class="btn btn-xs" data-edit-file="${esc(it.path)}">Edit</button>
          <button class="btn btn-accent btn-xs" data-dl-file="${esc(it.path)}">Download</button>
          <button class="btn btn-xs" data-xfer-file="${esc(it.path)}">Transfer</button>` : ''}
          <button class="btn btn-xs" data-ren-file="${esc(it.path)}" data-ren-name="${esc(it.name)}">Rename</button>
          <button class="btn btn-danger btn-xs" data-del-file="${esc(it.path)}" data-is-dir="${it.is_dir ? '1' : '0'}">Delete</button>
        </td>
      </tr>`;
    }).join('') : `<tr><td colspan="4" style="color:var(--muted);padding:20px;">Empty directory or no matching files. Drag and drop files here to upload.</td></tr>`;
  }
  async function openFileEditor(remotePath) {
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.read', params: { path: remotePath, max_bytes: 2097152 } }) });
    if (!r.ok || !r.data.ok) return toast(r.data.error || 'Failed to read file', 'danger');
    const d = r.data.data || {};
    if (d.encoding === 'base64') return toast('Binary file cannot be edited as text — use Download.', 'warn');
    state.files.editingPath = remotePath;
    $('editor-path').textContent = `${state.files.nodeId} :: ${remotePath}`;
    $('editor-meta').textContent = `${formatBytes(d.total_size)} · ${d.line_count || 0} lines · SHA256 ${(d.sha256 || '').slice(0, 16)}`;
    $('editor-content').value = r.data.output || '';
    $('editor-backdrop').classList.add('open');
    scheduleSaveUiState();
  }
  $('editor-content').addEventListener('input', () => scheduleSaveUiState());
  $('editor-save-btn').onclick = async () => {
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.write', params: { path: state.files.editingPath, content: $('editor-content').value, encoding: 'utf-8', create_dirs: true } }) });
    if (r.ok && r.data.ok) { toast('File saved', 'ok'); state.files.editingPath = ''; $('editor-backdrop').classList.remove('open'); scheduleSaveUiState(true); browseFiles(state.files.path); }
    else toast(r.data.error || 'Save failed', 'danger');
  };
  $('editor-close-btn').onclick = () => { state.files.editingPath = ''; $('editor-backdrop').classList.remove('open'); scheduleSaveUiState(true); };
  $('editor-content').addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); $('editor-save-btn').click(); } });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeDialog(); if ($('editor-backdrop').classList.contains('open')) { state.files.editingPath = ''; $('editor-backdrop').classList.remove('open'); scheduleSaveUiState(true); } $('transfers-backdrop').classList.remove('open'); } });

  async function sha256Hex(buffer) {
    if (!window.crypto || !window.crypto.subtle) return '';
    const hash = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  async function uploadFilesList(fileList) {
    if (!state.files.nodeId || !state.files.path) return toast('Open a remote folder first', 'warn');
    const CHUNK = 1024 * 1024, bar = $('files-upload-progress');
    bar.classList.remove('hidden');
    for (const file of Array.from(fileList)) {
      const targetPath = joinRemotePath(state.files.path, file.name), pathB64 = utf8ToBase64(targetPath);
      const fullBuf = await file.arrayBuffer(), fullSha = await sha256Hex(fullBuf), total = fullBuf.byteLength;
      let offset = 0;
      try {
        while (offset < total || total === 0) {
          const end = Math.min(offset + CHUNK, total), slice = fullBuf.slice(offset, end), chunkSha = await sha256Hex(slice), isFinal = end >= total;
          const pct = total > 0 ? Math.round((end / total) * 100) : 100;
          $('files-upload-label').textContent = `Uploading ${file.name}...`; $('files-upload-fill').style.width = pct + '%'; $('files-upload-pct').textContent = pct + '%';
          const hdrs = { 'Content-Type': 'application/octet-stream', 'X-MASS-CSRF': state.csrf, 'X-MASS-Node-Id': state.files.nodeId, 'X-MASS-Path-B64': pathB64, 'X-MASS-Offset': String(offset), 'X-MASS-Truncate': offset === 0 ? '1' : '0' };
          if (chunkSha) hdrs['X-MASS-Chunk-SHA256'] = chunkSha;
          if (isFinal) { hdrs['X-MASS-Finalize'] = '1'; if (fullSha) hdrs['X-MASS-Expected-SHA256'] = fullSha; }
          const resp = await fetch('/api/files/upload_chunk?node_id=' + encodeURIComponent(state.files.nodeId), { method: 'POST', credentials: 'same-origin', headers: hdrs, body: slice });
          if (!resp.ok) throw new Error(await resp.text() || `HTTP ${resp.status}`);
          offset = end; if (total === 0) break;
        }
        toast(`Uploaded ${file.name}`, 'ok');
      } catch (e) { toast(`Upload failed (${file.name}): ${e.message}`, 'danger'); }
    }
    bar.classList.add('hidden'); browseFiles(state.files.path);
  }
  $('files-node').onchange = () => { state.files.nodeId = $('files-node').value; state.files.roots = []; state.files.path = ''; browseFiles(''); };
  $('files-filter').oninput = (e) => { state.files.filter = e.target.value; renderFiles(); };
  $('files-sort').onchange = (e) => { state.files.sort = e.target.value; renderFiles(); };
  $('files-sync-btn').onclick = () => browseFiles(state.files.path);
  $('files-up-btn').onclick = () => { if (state.files.parentPath) browseFiles(state.files.parentPath); };
  $('files-jump-btn').onclick = () => { const p = $('files-jump').value.trim(); if (p) browseFiles(p); };
  $('files-jump').onkeydown = (e) => { if (e.key === 'Enter') $('files-jump-btn').click(); };
  $('files-roots').onclick = (e) => { const b = e.target.closest('[data-root-path]'); if (b) browseFiles(b.dataset.rootPath); };
  $('files-crumbs').onclick = (e) => { const b = e.target.closest('[data-crumb]'); if (b) browseFiles(b.dataset.crumb); };
  $('files-upload-btn').onclick = () => $('files-upload-input').click();
  $('files-upload-input').onchange = (e) => { if (e.target.files.length) uploadFilesList(e.target.files); e.target.value = ''; };
  const dz = $('files-dropzone');
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag-over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('drag-over'); if (e.dataTransfer.files.length) uploadFilesList(e.dataTransfer.files); });

  $('files-mkdir-btn').onclick = () => {
    openDialog({
      title: 'Create New Folder',
      bodyHtml: `<label class="field-label">Folder Name</label><input id="dlg-mkdir" class="input mono" placeholder="new-folder">`,
      buttons: [{ label: 'Cancel' }, { label: 'Create', cls: 'btn-primary', onClick: async (close) => {
        const name = $('dlg-mkdir').value.trim(); if (!name) return;
        const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.mkdir', params: { path: joinRemotePath(state.files.path, name) } }) });
        close(); if (r.ok && r.data.ok) { toast('Folder created', 'ok'); browseFiles(state.files.path); } else toast(r.data.error || 'Failed', 'danger');
      }}]
    });
    setTimeout(() => $('dlg-mkdir')?.focus(), 50);
  };
  $('files-newfile-btn').onclick = () => {
    openDialog({
      title: 'Create New Text File',
      bodyHtml: `<label class="field-label">Filename</label><input id="dlg-newfile" class="input mono" placeholder="notes.txt">`,
      buttons: [{ label: 'Cancel' }, { label: 'Create & Edit', cls: 'btn-primary', onClick: async (close) => {
        const name = $('dlg-newfile').value.trim(); if (!name) return;
        const p = joinRemotePath(state.files.path, name);
        const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.write', params: { path: p, content: '', encoding: 'utf-8', create_dirs: true } }) });
        close(); if (r.ok && r.data.ok) { await browseFiles(state.files.path); openFileEditor(p); } else toast(r.data.error || 'Failed', 'danger');
      }}]
    });
    setTimeout(() => $('dlg-newfile')?.focus(), 50);
  };
  $('files-tbody').onclick = async (e) => {
    const ob = e.target.closest('[data-open-entry]');
    if (ob) { if (ob.dataset.isDir === '1') browseFiles(ob.dataset.openEntry); else openFileEditor(ob.dataset.openEntry); return; }
    const eb = e.target.closest('[data-edit-file]'); if (eb) { openFileEditor(eb.dataset.editFile); return; }
    const db = e.target.closest('[data-dl-file]'); if (db) { window.location.href = `/api/files/download?node_id=${encodeURIComponent(state.files.nodeId)}&path_b64=${encodeURIComponent(utf8ToBase64(db.dataset.dlFile))}`; return; }
    const xb = e.target.closest('[data-xfer-file]'); if (xb) { $('xfer-src-node').value = state.files.nodeId; $('xfer-src-path').value = xb.dataset.xferFile; $('xfer-dst-path').value = xb.dataset.xferFile; openTransfersModal(); return; }
    const rb = e.target.closest('[data-ren-file]');
    if (rb) {
      const oldPath = rb.dataset.renFile, oldName = rb.dataset.renName;
      openDialog({
        title: 'Rename / Move',
        bodyHtml: `<label class="field-label">New Name or Destination Path</label><input id="dlg-ren" class="input mono" value="${esc(oldName)}">`,
        buttons: [{ label: 'Cancel' }, { label: 'Rename', cls: 'btn-primary', onClick: async (close) => {
          const val = $('dlg-ren').value.trim(); if (!val || val === oldName) return close();
          const dst = (val.includes('/') || val.includes('\\')) ? val : joinRemotePath(state.files.path, val);
          const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.move', params: { source: oldPath, destination: dst, overwrite: false } }) });
          close(); if (r.ok && r.data.ok) { toast('Renamed', 'ok'); browseFiles(state.files.path); } else toast(r.data.error || 'Failed', 'danger');
        }}]
      });
      return;
    }
    const dl = e.target.closest('[data-del-file]');
    if (dl) {
      const p = dl.dataset.delFile, isDir = dl.dataset.isDir === '1';
      openDialog({
        title: 'Confirm Delete',
        bodyHtml: `<p style="color:var(--muted);">Permanently delete <span class="mono" style="color:var(--text)">${esc(p)}</span> on <span class="mono">${esc(state.files.nodeId)}</span>?</p>`,
        buttons: [{ label: 'Cancel' }, { label: 'Delete', cls: 'btn-danger-solid', onClick: async (close) => {
          close();
          const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.files.nodeId, action: 'files.delete', params: { path: p, recursive: isDir } }) });
          if (r.ok && r.data.ok) { toast('Deleted', 'ok'); browseFiles(state.files.path); } else toast(r.data.error || 'Failed', 'danger');
        }}]
      });
    }
  };
  async function openTransfersModal() { $('transfers-backdrop').classList.add('open'); await refreshTransfers(); }
  async function refreshTransfers() {
    const r = await api('/api/files/transfers'); if (!r.ok) return;
    const list = r.data.transfers || [];
    $('xfer-tbody').innerHTML = list.length ? list.map(j => {
      const pct = j.total_bytes > 0 ? Math.round((j.bytes_transferred / j.total_bytes) * 100) : (j.status === 'completed' ? 100 : 0);
      const cls = j.status === 'completed' ? 'ok' : (j.status === 'failed' ? 'danger' : 'accent');
      return `<tr><td class="mono">${esc(j.transfer_id)}</td><td class="mono" style="font-size:12px;">${esc(j.source_node_id)}:${esc(j.source_path)}<br>&rarr; ${esc(j.target_node_id)}:${esc(j.target_path)}</td><td class="mono">${formatBytes(j.bytes_transferred)} (${pct}%)</td><td><span class="status-badge ${cls}">${esc(j.status)}</span></td></tr>`;
    }).join('') : `<tr><td colspan="4" style="color:var(--muted);padding:16px;">No transfer jobs yet.</td></tr>`;
  }
  $('files-transfers-btn').onclick = openTransfersModal;
  $('transfers-close-btn').onclick = () => $('transfers-backdrop').classList.remove('open');
  $('xfer-refresh-btn').onclick = refreshTransfers;
  $('xfer-start-btn').onclick = async () => {
    const r = await api('/api/files/transfer', { method: 'POST', body: JSON.stringify({ source_node_id: $('xfer-src-node').value, target_node_id: $('xfer-dst-node').value, source_path: $('xfer-src-path').value.trim(), target_path: $('xfer-dst-path').value.trim() }) });
    if (r.ok && r.data.ok) { toast('Transfer started', 'ok'); refreshTransfers(); } else toast(r.data.error || 'Failed', 'danger');
  };


  async function refreshSystemView() {
    const nodeId = $('sys-node').value || state.system.nodeId;
    if (!nodeId) return;
    state.system.nodeId = nodeId;
    if (state.system.subtab === 'processes') await fetchProcesses();
    else if (state.system.subtab === 'windows') await fetchWindows();
  }
  async function fetchProcesses() {
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'process.list', params: { sort_by: 'ram', limit: 150 } }) });
    if (!r.ok || !r.data.ok) { $('proc-tbody').innerHTML = `<tr><td colspan="6" style="color:var(--danger);padding:16px;">${esc(r.data.error || 'Failed')}</td></tr>`; return; }
    state.system.processes = r.data.data?.processes || [];
    const byPid = {};
    (r.data.output || '').split(/\r?\n/).forEach(line => {
      const m = line.match(/^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(\d+)\s+/);
      if (m) byPid[Number(m[1])] = { ppid: Number(m[2]), ram_mb: Number(m[3]), threads: Number(m[4]) };
    });
    state.system.processes.forEach(p => { const ex = byPid[Number(p.pid)]; if (ex) { if (p.ram_mb == null) p.ram_mb = ex.ram_mb; if (p.threads == null) p.threads = ex.threads; } });
    renderProcesses();
  }
  function renderProcesses() {
    const q = state.system.filter.trim().toLowerCase();
    const list = state.system.processes.filter(p => !q || (p.name || '').toLowerCase().includes(q) || String(p.pid).includes(q) || (p.cmdline || '').toLowerCase().includes(q));
    $('proc-count-label').textContent = `${list.length} processes`;
    $('proc-tbody').innerHTML = list.map(p => `<tr>
      <td class="mono">${p.pid}</td><td style="font-weight:500;">${esc(p.name)}</td><td class="mono">${(Number(p.ram_mb) || 0).toFixed(1)} MB</td>
      <td class="mono" style="color:var(--muted)">${p.threads || 0}</td>
      <td class="mono" style="color:var(--muted);font-size:12px;max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(p.cmdline || '')}">${esc(p.cmdline || '-')}</td>
      <td style="text-align:right;"><button class="btn btn-danger btn-xs" data-kill-pid="${p.pid}" data-kill-name="${esc(p.name)}">Kill</button></td>
    </tr>`).join('') || `<tr><td colspan="6" style="color:var(--muted);padding:16px;">No matching processes.</td></tr>`;
  }
  async function fetchWindows() {
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'windows.list', params: { include_minimized: true } }) });
    if (!r.ok || !r.data.ok) { $('win-tbody').innerHTML = `<tr><td colspan="5" style="color:var(--danger);padding:16px;">${esc(r.data.error || 'Failed')}</td></tr>`; return; }
    state.system.windows = r.data.data?.windows || [];
    renderWindows();
  }
  function renderWindows() {
    const q = state.system.filter.trim().toLowerCase();
    const list = state.system.windows.filter(w => !q || (w.title || '').toLowerCase().includes(q) || (w.process_name || '').toLowerCase().includes(q));
    $('win-count-label').textContent = `${list.length} windows`;
    $('win-tbody').innerHTML = list.map(w => `<tr>
      <td>${w.is_focused ? '<span class="status-badge xs accent" style="margin-right:7px;">FOCUSED</span>' : ''}${esc(w.title || '(untitled)')}</td>
      <td class="mono" style="color:var(--muted)">${esc(w.process_name || '-')}</td>
      <td class="mono" style="color:var(--muted);font-size:12px;">${w.width}x${w.height} @ ${w.x},${w.y}</td>
      <td><span class="status-badge xs neutral">${esc(w.state || 'normal')}</span></td>
      <td style="text-align:right;white-space:nowrap;">
        <button class="btn btn-accent btn-xs" data-win-act="windows.focus" data-wid="${esc(w.window_id)}">Focus</button>
        <button class="btn btn-xs" data-win-snap="left" data-wid="${esc(w.window_id)}">Left</button>
        <button class="btn btn-xs" data-win-snap="right" data-wid="${esc(w.window_id)}">Right</button>
        <button class="btn btn-xs" data-win-act="windows.minimize" data-wid="${esc(w.window_id)}">Min</button>
        <button class="btn btn-xs" data-win-act="windows.maximize" data-wid="${esc(w.window_id)}">Max</button>
        <button class="btn btn-danger btn-xs" data-win-act="windows.close" data-wid="${esc(w.window_id)}">Close</button>
      </td>
    </tr>`).join('') || `<tr><td colspan="5" style="color:var(--muted);padding:16px;">No open windows detected.</td></tr>`;
  }
  $('sys-node').onchange = () => { state.system.nodeId = $('sys-node').value; refreshSystemView(); };
  $('sys-refresh-btn').onclick = refreshSystemView;
  $('sys-filter').oninput = (e) => { state.system.filter = e.target.value; if (state.system.subtab === 'processes') renderProcesses(); else if (state.system.subtab === 'windows') renderWindows(); };
  $('sys-sub-seg').onclick = (e) => {
    const b = e.target.closest('.seg-btn'); if (!b) return;
    applySystemSubtabUi(b.dataset.sub);
    scheduleSaveUiState();
    refreshSystemView();
  };
  $('proc-launch-btn').onclick = async () => {
    const cmd = $('proc-launch-cmd').value.trim(), cwd = $('proc-launch-cwd').value.trim(); if (!cmd) return;
    const params = { command: cmd }; if (cwd) params.cwd = cwd;
    const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'process.launch', params }) });
    if (r.ok && r.data.ok) { toast('Launched ' + cmd, 'ok'); $('proc-launch-cmd').value = ''; fetchProcesses(); } else toast(r.data.error || 'Failed', 'danger');
  };
  $('proc-tbody').onclick = (e) => {
    const b = e.target.closest('[data-kill-pid]'); if (!b) return;
    const pid = Number(b.dataset.killPid), name = b.dataset.killName;
    openDialog({
      title: `Terminate Process — ${name} (PID ${pid})`,
      bodyHtml: `<p style="color:var(--muted);">Force terminate <span class="mono" style="color:var(--text)">${esc(name)}</span> (PID ${pid})?</p>`,
      buttons: [{ label: 'Cancel' }, { label: 'Terminate', cls: 'btn-danger-solid', onClick: async (close) => {
        close();
        const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'process.kill', params: { pid, force: true } }) });
        if (r.ok && r.data.ok) { toast(`Terminated PID ${pid}`, 'ok'); fetchProcesses(); } else toast(r.data.error || 'Failed', 'danger');
      }}]
    });
  };
  document.querySelectorAll('[data-tile]').forEach(btn => {
    btn.onclick = async () => {
      const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'windows.sort', params: { mode: btn.dataset.tile } }) });
      if (r.ok && r.data.ok) { toast(`Tiled windows (${btn.dataset.tile})`, 'ok'); fetchWindows(); } else toast(r.data.error || 'Failed', 'danger');
    };
  });
  $('win-tbody').onclick = async (e) => {
    const ab = e.target.closest('[data-win-act]');
    if (ab) {
      const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: ab.dataset.winAct, params: { window_id: ab.dataset.wid } }) });
      if (r.ok && r.data.ok) { toast(r.data.summary || 'Updated', 'ok'); fetchWindows(); } else toast(r.data.error || 'Failed', 'danger');
      return;
    }
    const sb = e.target.closest('[data-win-snap]');
    if (sb) {
      const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: 'windows.move_resize', params: { window_id: sb.dataset.wid, snap: sb.dataset.winSnap } }) });
      if (r.ok && r.data.ok) { toast(`Snapped ${sb.dataset.winSnap}`, 'ok'); fetchWindows(); } else toast(r.data.error || 'Failed', 'danger');
    }
  };
  document.querySelectorAll('[data-diag]').forEach(btn => {
    btn.onclick = async () => {
      $('diag-output').textContent = `Running ${btn.dataset.diag} on ${state.system.nodeId}...`;
      const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: state.system.nodeId, action: btn.dataset.diag, params: {} }) });
      $('diag-output').textContent = (r.ok && r.data.ok) ? (r.data.output || JSON.stringify(r.data.data || r.data, null, 2)) : ('Error: ' + (r.data.error || `HTTP ${r.status}`));
    };
  });


  const meshBlockStore = new Map();
  let meshBlockSeq = 0;

  function initMermaidOnce() {
    if (mermaidReady || typeof window.mermaid === 'undefined') return mermaidReady;
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    try {
      window.mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'strict',
        theme: 'base',
        suppressErrorRendering: true,
        themeVariables: isLight ? {
          darkMode: false,
          background: '#FAF5E9',
          primaryColor: '#EAE1CC',
          primaryTextColor: '#0B0A08',
          primaryBorderColor: '#8E846F',
          secondaryColor: '#F3EBDA',
          secondaryTextColor: '#0B0A08',
          secondaryBorderColor: '#D3C8AE',
          tertiaryColor: '#EAE1CC',
          tertiaryTextColor: '#0B0A08',
          tertiaryBorderColor: '#8E846F',
          lineColor: '#6B6558',
          textColor: '#0B0A08',
          mainBkg: '#EAE1CC',
          nodeBorder: '#8E846F',
          clusterBkg: '#F3EBDA',
          clusterBorder: '#D3C8AE',
          edgeLabelBackground: '#FAF5E9',
          fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, sans-serif',
          fontSize: '13px'
        } : {
          darkMode: true,
          background: '#131210',
          primaryColor: '#1B1916',
          primaryTextColor: '#F3EBDA',
          primaryBorderColor: '#5A5548',
          secondaryColor: '#131210',
          secondaryTextColor: '#F3EBDA',
          secondaryBorderColor: '#2E2B25',
          tertiaryColor: '#1B1916',
          tertiaryTextColor: '#F3EBDA',
          tertiaryBorderColor: '#5A5548',
          lineColor: '#9A9282',
          textColor: '#F3EBDA',
          mainBkg: '#1B1916',
          nodeBorder: '#5A5548',
          clusterBkg: '#0B0A08',
          clusterBorder: '#2E2B25',
          edgeLabelBackground: '#131210',
          fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, sans-serif',
          fontSize: '13px'
        }
      });
      mermaidReady = true;
    } catch (_) {}
    return mermaidReady;
  }

  function sanitizeSvgMarkup(rawSvg) {
    try {
      const doc = new DOMParser().parseFromString(rawSvg, 'image/svg+xml');
      if (doc.querySelector('parsererror')) return null;
      const svg = doc.documentElement;
      if (!svg || svg.tagName.toLowerCase() !== 'svg') return null;
      const ALLOWED_TAGS = new Set([
        'svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
        'text', 'tspan', 'defs', 'lineargradient', 'radialgradient', 'stop',
        'marker', 'clippath', 'title', 'desc'
      ]);
      const allEls = Array.from(svg.querySelectorAll('*'));
      for (const el of allEls) {
        if (!ALLOWED_TAGS.has((el.localName || el.tagName || '').toLowerCase())) {
          el.remove();
        }
      }
      const walk = [svg, ...svg.querySelectorAll('*')];
      walk.forEach(el => {
        Array.from(el.attributes).forEach(attr => {
          const name = attr.name.toLowerCase();
          const val = (attr.value || '').replace(/[\u0000-\u0020]+/g, '').toLowerCase();
          if (name.startsWith('on') || name.startsWith('data-') || name === 'style' || name === 'srcdoc') {
            el.removeAttribute(attr.name);
            return;
          }
          if ((name === 'href' || name === 'xlink:href' || name === 'src') &&
              (val.startsWith('javascript:') || val.startsWith('data:') || val.startsWith('vbscript:'))) {
            el.removeAttribute(attr.name);
          }
        });
      });
      if (!svg.getAttribute('xmlns')) svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
      return new XMLSerializer().serializeToString(svg);
    } catch (_) {
      return null;
    }
  }

  function looksLikeAsciiDiagram(code) {
    if (/[┌┐└┘─│├┤┬┴┼╭╮╰╯═║╔╗╚╝▶◀▲▼►◄]/.test(code)) return true;
    const lines = code.split('\n');
    if (lines.length < 3) return false;
    let artLines = 0;
    for (const l of lines) {
      if (/\+[-=]{2,}\+|-->|<--|^\s*\|.+\|\s*$/.test(l)) artLines++;
    }
    return artLines >= 2;
  }

  function buildCodeOrDiagramCard(langRaw, rawCode) {
    const lang = (langRaw || '').trim().toLowerCase();
    const id = 'mdb_' + (++meshBlockSeq);
    meshBlockStore.set(id, rawCode);

    if (lang === 'mermaid') {
      return `<div class="md-diagram-card" data-diagram-id="${id}">
        <div class="md-diagram-bar">
          <span class="md-diagram-label">Mermaid Diagram</span>
          <div class="md-diagram-actions">
            <button class="btn btn-xs" data-md-toggle-src="${id}">Source</button>
            <button class="btn btn-xs" data-md-copy="${id}">Copy</button>
            <button class="btn btn-xs" data-md-expand="${id}">Expand</button>
          </div>
        </div>
        <div class="md-diagram-canvas md-mermaid-slot" data-mermaid-id="${id}">
          <span class="mono" style="color:var(--muted);font-size:12px;">Rendering diagram...</span>
        </div>
        <pre class="md-diagram-src hidden">${esc(rawCode)}</pre>
      </div>`;
    }

    const isSvgBlock = lang === 'svg' || ((lang === 'xml' || lang === 'html' || !lang) && /<svg[\s>]/i.test(rawCode) && /<\/svg>/i.test(rawCode));
    if (isSvgBlock) {
      const cleanSvg = sanitizeSvgMarkup(rawCode.trim());
      if (cleanSvg) {
        return `<div class="md-diagram-card" data-diagram-id="${id}">
          <div class="md-diagram-bar">
            <span class="md-diagram-label">SVG Drawing</span>
            <div class="md-diagram-actions">
              <button class="btn btn-xs" data-md-toggle-src="${id}">Source</button>
              <button class="btn btn-xs" data-md-copy="${id}">Copy</button>
              <button class="btn btn-xs" data-md-expand="${id}">Expand</button>
            </div>
          </div>
          <div class="md-diagram-canvas">${cleanSvg}</div>
          <pre class="md-diagram-src hidden">${esc(rawCode)}</pre>
        </div>`;
      }
    }

    const isAscii = ['ascii', 'diagram', 'art', 'box', 'chart'].includes(lang) ||
      ((!lang || lang === 'text' || lang === 'txt' || lang === 'plaintext') && looksLikeAsciiDiagram(rawCode));
    if (isAscii) {
      return `<div class="md-code-block md-ascii-diagram">
        <div class="md-code-head">
          <span>DIAGRAM</span>
          <button class="btn btn-xs" data-md-copy="${id}">Copy</button>
        </div>
        <pre>${esc(rawCode)}</pre>
      </div>`;
    }

    return `<div class="md-code-block">
      <div class="md-code-head">
        <span>${esc(lang ? lang.toUpperCase() : 'CODE')}</span>
        <button class="btn btn-xs" data-md-copy="${id}">Copy</button>
      </div>
      <pre><code>${esc(rawCode)}</code></pre>
    </div>`;
  }

  function stripProseEmojis(text) {
    return String(text || '').replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0E}\u{FE0F}\u{200D}]+/gu, '').replace(/\s{2,}/g, ' ');
  }

  function renderInlineMd(raw) {
    const codeSlots = [];
    let s = String(raw || '').replace(/`([^`\n]+)`/g, (_, code) => {
      const idx = codeSlots.length;
      codeSlots.push(`<code class="md-inline-code">${esc(code)}</code>`);
      return `\u0001IC_${idx}\u0001`;
    });
    s = stripProseEmojis(s);
    s = esc(s);
    s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_, alt, url) => {
      const u = url.trim();
      if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(u)) {
        return `<img class="md-img" src="${u}" alt="${alt}" loading="lazy">`;
      }
      return alt;
    });
    s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => {
      const u = url.trim();
      if (/^(https?:\/\/|\/|#)/i.test(u)) {
        return `<a href="${u}" target="_blank" rel="noopener noreferrer">${label}</a>`;
      }
      return label;
    });
    s = s.replace(/\*\*\*([^*\n]+)\*\*\*/g, '<strong><em>$1</em></strong>');
    s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
    s = s.replace(/~~([^~\n]+)~~/g, '<del>$1</del>');
    s = s.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');
    s = s.replace(/(~?\b\d{2,3}(?:\.\d+)?%)/g, (full) => {
      const val = parseFloat(full.replace(/[^0-9.]/g, ''));
      if (!Number.isFinite(val) || val < 80 || val > 100) return full;
      const cls = val >= 92 ? 'danger' : 'warn';
      return `<span class="md-metric-badge ${cls}">${full}</span>`;
    });
    s = s.replace(/(\b\d{2,3}(?:\.\d+)?\s?°C\b)/g, (full) => {
      const val = parseFloat(full);
      if (!Number.isFinite(val) || val < 75 || val > 130) return full;
      const cls = val >= 88 ? 'danger' : 'warn';
      return `<span class="md-metric-badge ${cls}">${full}</span>`;
    });
    s = s.replace(/\u0001IC_(\d+)\u0001/g, (_, i) => codeSlots[Number(i)] || '');
    return s;
  }

  function splitTableRow(line) {
    let t = line.trim();
    if (t.startsWith('|')) t = t.slice(1);
    if (t.endsWith('|')) t = t.slice(0, -1);
    return t.split('|').map(c => c.trim());
  }

  function renderMarkdown(markdownText) {
    let text = String(markdownText || '').replace(/\r\n/g, '\n');
    const blocks = [];
    const stash = (html) => {
      const idx = blocks.length;
      blocks.push(html);
      return `\n\u0000BLK_${idx}\u0000\n`;
    };

    text = text.replace(/^(```|~~~)([^\n]*)\n([\s\S]*?)^\1[ \t]*$/gm, (_, _f, lang, code) => {
      return stash(buildCodeOrDiagramCard(lang, code.replace(/\n$/, '')));
    });

    text = text.replace(/<svg\b[\s\S]*?<\/svg>/gi, (svgRaw) => {
      const clean = sanitizeSvgMarkup(svgRaw);
      if (!clean) return svgRaw;
      return stash(buildCodeOrDiagramCard('svg', svgRaw));
    });

    const lines = text.split('\n');
    const out = [];
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) { i++; continue; }

      const blkM = trimmed.match(/^\u0000BLK_(\d+)\u0000$/);
      if (blkM) {
        out.push(blocks[Number(blkM[1])]);
        i++;
        continue;
      }

      const hM = trimmed.match(/^(#{1,6})\s+(.+)$/);
      if (hM) {
        const lvl = hM[1].length;
        out.push(`<h${lvl}>${renderInlineMd(hM[2].replace(/\s+#+$/, ''))}</h${lvl}>`);
        i++;
        continue;
      }

      if (/^([-*_])\1{2,}\s*$/.test(trimmed)) {
        out.push('<hr>');
        i++;
        continue;
      }

      if (trimmed.includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)+\|?\s*$/.test(lines[i + 1])) {
        const headers = splitTableRow(lines[i]);
        const alignCells = splitTableRow(lines[i + 1]).map(c => {
          const left = c.startsWith(':'), right = c.endsWith(':');
          if (left && right) return 'center';
          if (right) return 'right';
          return 'left';
        });
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes('|') && !/^\u0000BLK_\d+\u0000$/.test(lines[i].trim())) {
          rows.push(splitTableRow(lines[i]));
          i++;
        }
        const thHtml = headers.map((h, ci) => `<th style="text-align:${alignCells[ci] || 'left'}">${renderInlineMd(h)}</th>`).join('');
        const tbHtml = rows.map(r => `<tr>${headers.map((_, ci) => `<td style="text-align:${alignCells[ci] || 'left'}">${renderInlineMd(r[ci] || '')}</td>`).join('')}</tr>`).join('');
        out.push(`<div class="md-table-wrap"><table class="md-table"><thead><tr>${thHtml}</tr></thead><tbody>${tbHtml}</tbody></table></div>`);
        continue;
      }

      if (/^>\s?/.test(trimmed)) {
        const qLines = [];
        while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ''));
          i++;
        }
        out.push(`<blockquote>${qLines.map(l => renderInlineMd(l)).join('<br>')}</blockquote>`);
        continue;
      }

      if (/^\s*[-*+]\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          const content = lines[i].replace(/^\s*[-*+]\s+/, '');
          const taskM = content.match(/^\[( |x|X)\]\s+(.*)$/);
          if (taskM) {
            const done = taskM[1].toLowerCase() === 'x';
            items.push(`<li class="md-task"><span class="md-chk${done ? ' checked' : ''}">${done ? '✓' : ''}</span><span>${renderInlineMd(taskM[2])}</span></li>`);
          } else {
            items.push(`<li>${renderInlineMd(content)}</li>`);
          }
          i++;
        }
        out.push(`<ul>${items.join('')}</ul>`);
        continue;
      }

      if (/^\s*\d+\.\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(`<li>${renderInlineMd(lines[i].replace(/^\s*\d+\.\s+/, ''))}</li>`);
          i++;
        }
        out.push(`<ol>${items.join('')}</ol>`);
        continue;
      }

      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^\u0000BLK_\d+\u0000$/.test(lines[i].trim()) &&
        !/^(#{1,6})\s+/.test(lines[i].trim()) &&
        !/^([-*_])\1{2,}\s*$/.test(lines[i].trim()) &&
        !/^>\s?/.test(lines[i].trim()) &&
        !/^\s*[-*+]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i])
      ) {
        if (lines[i].includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)+\|?\s*$/.test(lines[i + 1])) break;
        pLines.push(lines[i]);
        i++;
      }
      if (pLines.length) {
        out.push(`<p>${pLines.map(l => renderInlineMd(l)).join('<br>')}</p>`);
      }
    }

    return out.join('');
  }

  async function hydrateMeshDiagrams(container) {
    if (!container) return;
    const slots = container.querySelectorAll('.md-mermaid-slot[data-mermaid-id]');
    if (!slots.length) return;
    if (typeof window.mermaid === 'undefined') {
      if (!window.__massMermaidWait) {
        window.__massMermaidWait = true;
        window.addEventListener('load', () => hydrateMeshDiagrams($('mesh-chat-feed')), { once: true });
      }
      return;
    }
    const okInit = initMermaidOnce();
    for (const slot of slots) {
      if (slot.dataset.rendered === '1') continue;
      const id = slot.dataset.mermaidId;
      const src = meshBlockStore.get(id) || '';
      if (!okInit) {
        slot.innerHTML = `<div class="md-diagram-err">Diagram renderer unavailable — click Source to view raw Mermaid markup.</div>`;
        continue;
      }
      const renderId = 'mmd_' + id + '_' + Math.floor(Math.random() * 100000);
      try {
        const res = await window.mermaid.render(renderId, src);
        slot.innerHTML = res.svg || '';
        slot.dataset.rendered = '1';
      } catch (err) {
        const stray = document.getElementById('d' + renderId);
        if (stray) stray.remove();
        slot.innerHTML = `<div class="md-diagram-err">Diagram syntax could not be rendered — showing source:<pre class="md-diagram-src" style="margin-top:8px;border:1px solid var(--hairline);border-radius:6px;">${esc(src)}</pre></div>`;
        slot.dataset.rendered = '1';
      }
    }
  }


  function loadMeshThreads() {
    try { const raw = localStorage.getItem('mass_mesh_threads_v3'); if (raw) state.mesh.threads = JSON.parse(raw); } catch (_) {}
    if (!state.mesh.threads || !state.mesh.threads.length) {
      state.mesh.threads = [{ id: 'c_' + Date.now(), title: 'New Session', targetLabel: 'Cluster', createdAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), messages: [] }];
    }
    if (!state.mesh.activeThreadId || !state.mesh.threads.some(t => t.id === state.mesh.activeThreadId)) {
      state.mesh.activeThreadId = state.mesh.threads[0].id;
    }
  }
  function saveMeshThreads() { try { localStorage.setItem('mass_mesh_threads_v3', JSON.stringify(state.mesh.threads.slice(0, 30))); } catch (_) {} }
  function activeMeshThread() { return state.mesh.threads.find(t => t.id === state.mesh.activeThreadId) || state.mesh.threads[0]; }

  function cleanModelName(m) {
    let raw = String((typeof m === 'string' ? m : (m?.name || m?.id)) || 'None').trim();
    if (!raw) return 'None';
    raw = raw.replace(/^.*[\\/]/, '');
    raw = raw.replace(/@sha256:[0-9a-f]+/gi, '');
    raw = raw.replace(/\.gguf$/i, '');
    if (/^sha256[-:][0-9a-f]{12,}$/i.test(raw) || /^[0-9a-f]{32,}$/i.test(raw)) {
      return 'Local Model';
    }
    return raw.trim() || 'Local Model';
  }

  function selectedBrainModel() {
    const idx = Number($('mesh-brain').value);
    return Number.isFinite(idx) ? state.models[idx] : null;
  }

  function selectedTargetLabel() {
    const val = $('mesh-target').value;
    if (!val) return 'All Nodes (Cluster)';
    const n = state.nodes.find(x => x.node_id === val);
    return n ? (n.hostname || n.node_id) : val;
  }

  function policyTone(pol) {
    if (pol === 'strict') return { cls: 'cream', label: 'Strict' };
    if (pol === 'autonomous') return { cls: 'danger', label: 'Autonomous' };
    return { cls: 'cream', label: 'Hybrid' };
  }

  function updateMeshChrome() {
    const hasModels = state.models.length > 0;
    const thread = activeMeshThread();
    const hasMessages = thread && thread.messages.length > 0;

    $('mesh-no-model-alert').classList.toggle('hidden', hasModels);
    const collapseAllowed = hasModels && hasMessages;
    const showSummary = collapseAllowed && state.mesh.controlsCollapsed;

    $('mesh-controls').classList.toggle('hidden', !hasModels || showSummary);
    $('mesh-summary-bar').classList.toggle('hidden', !showSummary);
    $('mesh-collapse-controls').classList.toggle('hidden', !collapseAllowed);
    $('mesh-prompts-toggle').classList.toggle('hidden', !hasMessages);
    $('mesh-prompts-toggle').classList.toggle('btn-prompts-active', hasMessages && state.mesh.showChipsOnChat);
    $('mesh-chip-strip').classList.toggle('hidden', !hasMessages || !state.mesh.showChipsOnChat);

    $('mesh-input').disabled = !hasModels || state.mesh.busy;
    $('mesh-send-btn').disabled = !hasModels || state.mesh.busy;
    $('mesh-active-title').textContent = thread ? thread.title : 'New Session';

    const model = selectedBrainModel();
    const shortModel = model ? cleanModelName(model) : 'None';
    const shortModelTrim = shortModel.length > 26 ? shortModel.slice(0, 25) + '…' : shortModel;
    const targetName = selectedTargetLabel();
    const pol = policyTone(state.mesh.policy);

    $('mesh-summary-pills').innerHTML = `
      <span class="mono" style="color:var(--text);font-size:12.5px;font-weight:500;" title="${esc(shortModel)}">${esc(shortModelTrim)}</span>
      <span class="mono" style="color:var(--text-3);">&rarr;</span>
      <span class="mono" style="color:var(--text-2);font-size:12.5px;">${esc(targetName)}</span>
      <span style="color:var(--text-4);">·</span>
      <span class="status-badge xs ${pol.cls}">${esc(pol.label)}</span>
      ${state.mesh.attachScreen ? '<span class="status-badge xs cream">Vision</span>' : ''}
    `;

    $('mesh-route-hint').innerHTML = hasModels
      ? `${esc(shortModelTrim)} &rarr; ${esc(targetName)} · <span style="color:${pol.cls === 'danger' ? 'var(--danger)' : 'var(--text-2)'}">${esc(pol.label)}</span>`
      : `<span style="color:var(--warn)">Dispatch disabled until an AI model is available</span>`;

    const pseg = $('mesh-policy-seg');
    pseg.classList.toggle('tone-danger', state.mesh.policy === 'autonomous');
    pseg.querySelectorAll('.seg-btn').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.policy === state.mesh.policy)));
    requestAnimationFrame(() => positionSegThumb('mesh-policy-seg', 'mesh-policy-thumb'));
  }

  function setMeshPolicy(nextPolicy) {
    const isCluster = !$('mesh-target').value;
    if (nextPolicy === 'autonomous' && isCluster) {
      openDialog({
        title: 'Confirm Autonomous Cluster Policy',
        bodyHtml: `<p style="color:var(--muted);">You selected <strong style="color:var(--danger)">Autonomous</strong> policy while targeting <strong style="color:var(--text)">All Nodes (Cluster)</strong>. The agent will execute commands across your fleet without asking for manual approval. Continue?</p>`,
        buttons: [
          { label: 'Keep Current Policy' },
          { label: 'Enable Autonomous', cls: 'btn-danger-solid', onClick: (close) => { state.mesh.policy = 'autonomous'; try { localStorage.setItem('mass_mesh_policy', 'autonomous'); } catch (_) {} close(); updateMeshChrome(); } }
        ]
      });
      return;
    }
    state.mesh.policy = nextPolicy;
    try { localStorage.setItem('mass_mesh_policy', nextPolicy); } catch (_) {}
    updateMeshChrome();
  }

  function renderBrainSelector() {
    const sel = $('mesh-brain');
    const prev = sel.value;
    sel.innerHTML = '';
    if (!state.models.length) {
      const o = document.createElement('option');
      o.value = '';
      o.textContent = 'No models discovered';
      sel.appendChild(o);
      return;
    }
    const groups = {};
    state.models.forEach((m, idx) => {
      const host = `${m.compute_hostname || m.compute_node_id || 'Master'} · ${m.runtime || 'Local'}`;
      if (!groups[host]) groups[host] = [];
      groups[host].push({ m, idx });
    });
    Object.entries(groups).forEach(([host, items]) => {
      const og = document.createElement('optgroup');
      og.label = host;
      items.forEach(({ m, idx }) => {
        const o = document.createElement('option');
        o.value = String(idx);
        o.textContent = cleanModelName(m);
        og.appendChild(o);
      });
      sel.appendChild(og);
    });
    let matchedIdx = -1;
    if (state.mesh.brainKey) {
      matchedIdx = state.models.findIndex(m => modelKey(m) === state.mesh.brainKey);
    }
    if (matchedIdx >= 0) sel.value = String(matchedIdx);
    else if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
    const chosen = selectedBrainModel();
    if (chosen) state.mesh.brainKey = modelKey(chosen);
  }

  function renderMeshThreads() {
    $('mesh-threads-list').innerHTML = state.mesh.threads.map(t => `
      <div class="thread-item ${t.id === state.mesh.activeThreadId ? 'active' : ''}" data-thread="${esc(t.id)}">
        <div class="thread-info">
          <div class="thread-title">${esc(t.title)}</div>
          <div class="thread-sub">${esc(t.createdAt || '')}${t.targetLabel ? ' · ' + esc(t.targetLabel) : ''}</div>
        </div>
        <div class="thread-actions">
          <button class="thread-icon-btn" data-ren-thread="${esc(t.id)}" title="Rename session">${ICONS.pencil}</button>
          ${state.mesh.threads.length > 1 ? `<button class="thread-icon-btn del" data-del-thread="${esc(t.id)}" title="Delete session">${ICONS.trash}</button>` : ''}
        </div>
      </div>
    `).join('');
  }

  function applyMeshSessionsLayout() {
    $('mesh-layout').classList.toggle('sessions-collapsed', state.mesh.sessionsCollapsed);
    const btn = $('mesh-toggle-sessions');
    if (btn) {
      btn.textContent = state.mesh.sessionsCollapsed
        ? `Sessions (${state.mesh.threads.length})`
        : 'Hide Sessions';
    }
  }

  async function refreshSessionMemoryBadge() {
    if ($('app-shell').classList.contains('hidden')) return;
    const thread = activeMeshThread();
    const btn = $('mesh-mem-btn');
    if (!thread || !btn) return;
    try {
      const r = await api('/api/mesh/memory?session_id=' + encodeURIComponent(thread.id));
      if (r.ok && r.data.ok) {
        const bytes = Number(r.data.bytes) || 0;
        btn.innerHTML = bytes > 0
          ? `${statusDotSvg(true, 'online')}<span>mem.md</span>`
          : `<span>mem.md</span>`;
        btn.title = bytes > 0
          ? `Persistent session memory (${bytes} bytes) — click to view or edit`
          : 'No mem.md yet — auto-populated after turns or click to add pinned notes';
      }
    } catch (_) {}
  }

  async function openSessionMemoryModal(restoredContent) {
    const thread = activeMeshThread();
    if (!thread) return;
    let current = (typeof restoredContent === 'string') ? restoredContent : undefined;
    if (current === undefined) {
      const r = await api('/api/mesh/memory?session_id=' + encodeURIComponent(thread.id));
      current = (r.ok && r.data.ok && r.data.content) ? r.data.content : (
        `# SI Session Memory (\`${thread.id}\`)\n\n## Pinned Notes\n<!-- Add permanent facts, rules, or context that this SI chat should never forget. -->\n\n## Conversation Log\n`
      );
    }
    activeMemModalSessionId = thread.id;
    openDialog({
      title: `mem.md — ${thread.title}`,
      large: true,
      bodyHtml: `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;flex-wrap:wrap;">
          <span class="mono" style="font-size:12px;color:var(--text-3);">si_memory/${esc(thread.id)}/mem.md · injected on every turn</span>
          <div class="segmented" id="mem-mode-seg" role="group">
            <div class="seg-thumb" id="mem-mode-thumb"></div>
            <button class="seg-btn" data-mem-tab="edit" aria-pressed="true" style="height:26px;padding:0 12px;font-size:12px;">Edit</button>
            <button class="seg-btn" data-mem-tab="preview" aria-pressed="false" style="height:26px;padding:0 12px;font-size:12px;">Preview</button>
          </div>
        </div>
        <textarea id="mem-md-editor" class="textarea" style="height:calc(100% - 46px);min-height:360px;resize:none;">${esc(current)}</textarea>
        <div id="mem-md-preview" class="md-content hidden" style="height:calc(100% - 46px);overflow-y:auto;padding:12px 0;border-top:1px solid var(--divider);background:transparent;"></div>
      `,
      buttons: [
        { label: 'Clear mem.md', cls: 'btn-danger', onClick: async (close) => {
          await api('/api/mesh/memory/clear', { method: 'POST', body: JSON.stringify({ session_id: thread.id }) });
          toast('Session mem.md cleared', 'ok');
          refreshSessionMemoryBadge();
          close();
        }},
        { label: 'Cancel' },
        { label: 'Save mem.md', cls: 'btn-primary', onClick: async (close) => {
          const content = $('mem-md-editor').value;
          const sr = await api('/api/mesh/memory', { method: 'POST', body: JSON.stringify({ session_id: thread.id, content }) });
          if (sr.ok && sr.data.ok) {
            toast(`Saved mem.md (${sr.data.bytes} bytes)`, 'ok');
            refreshSessionMemoryBadge();
            close();
          } else {
            toast(sr.data.error || 'Failed to save mem.md', 'danger');
          }
        }}
      ]
    });
    $('mem-md-editor')?.addEventListener('input', () => scheduleSaveUiState());
    scheduleSaveUiState();
    requestAnimationFrame(() => positionSegThumb('mem-mode-seg', 'mem-mode-thumb'));
    $('mem-mode-seg').onclick = (e) => {
      const b = e.target.closest('.seg-btn'); if (!b) return;
      const isPrev = b.dataset.memTab === 'preview';
      $('mem-mode-seg').querySelectorAll('.seg-btn').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      positionSegThumb('mem-mode-seg', 'mem-mode-thumb');
      $('mem-md-editor').classList.toggle('hidden', isPrev);
      $('mem-md-preview').classList.toggle('hidden', !isPrev);
      if (isPrev) {
        $('mem-md-preview').innerHTML = renderMarkdown($('mem-md-editor').value);
        hydrateMeshDiagrams($('mem-md-preview'));
      }
    };
  }

  function formatPendingHeadline(p) {
    const node = state.nodes.find(n => n.node_id === p.target_node_id);
    const host = node ? (node.hostname || p.target_node_id) : (p.target_node_id || 'target');
    if (p.action === 'power.control') {
      const mode = String((p.params && p.params.mode) || 'shutdown').toLowerCase();
      const verb = mode === 'restart' ? 'Restart' : mode === 'sleep' ? 'Sleep' : mode === 'lock' ? 'Lock' : 'Shutdown';
      const delay = p.params && p.params.delay_sec ? ` (in ${p.params.delay_sec}s)` : '';
      return `${verb} ${host}${delay}?`;
    }
    if (p.action === 'process.kill') {
      const pid = p.params && p.params.pid ? `PID ${p.params.pid}` : 'process';
      return `Kill ${pid} on ${host}?`;
    }
    if (p.action === 'files.delete') {
      return `Delete file on ${host}?`;
    }
    return `Execute ${p.action} on ${host}?`;
  }

  function startShutdownCountdownIfNeeded(executedActions) {
    let changed = false;
    (executedActions || []).forEach(a => {
      if (!a || !a.ok) return;
      const act = String(a.action || '');
      if (act !== 'power.control' && act !== 'patch.reboot_schedule') return;
      const summaryText = `${a.summary || ''} ${a.output || ''}`;
      let mode = '';
      if (act === 'patch.reboot_schedule') {
        mode = (a.params && a.params.cancel) || /\bcancel/i.test(summaryText) ? 'cancel' : 'restart';
      } else {
        mode = String((a.params && a.params.mode) || (a.data && a.data.mode) || '').toLowerCase();
        if (!mode) {
          if (/\bcancel/i.test(summaryText)) mode = 'cancel';
          else if (/\b(restart|reboot)\b/i.test(summaryText)) mode = 'restart';
          else if (/\b(shutdown|power\s*off)\b/i.test(summaryText)) mode = 'shutdown';
        }
      }
      if (mode === 'cancel') {
        clearPowerForNode(a.target_node_id);
        changed = true;
        return;
      }
      if (mode !== 'shutdown' && mode !== 'restart') return;
      let rawDelay = Number((a.data && a.data.delay_sec) ?? (a.params && a.params.delay_sec) ?? 0);
      if (!Number.isFinite(rawDelay) || rawDelay <= 0) {
        const m = summaryText.match(/\b(?:in|delay|\/t)\s*[:=]?\s*(\d+)\s*s?\b/i);
        rawDelay = m ? Number(m[1]) : 15;
      }
      const delaySec = Math.max(5, Math.min(3600, rawDelay || 15));
      const key = `${a.target_node_id}:${a.action_id || 'sd'}`;
      if (!state.mesh.shutdownTimers[key]) {
        state.mesh.shutdownTimers[key] = {
          key,
          nodeId: a.target_node_id,
          mode,
          expiresAt: Date.now() + delaySec * 1000,
          cancelled: false
        };
      }
      recordLocalPendingPower(a.target_node_id, mode, delaySec, 'si_mesh', 'operator');
      changed = true;
    });
    if (changed) {
      savePendingPowerCache();
      fetchPendingPower().catch(() => {});
    }
  }

  function tickShutdownCountdowns() {
    const els = document.querySelectorAll('[data-sd-key]');
    if (!els.length) return;
    els.forEach(el => {
      const t = state.mesh.shutdownTimers[el.dataset.sdKey];
      if (!t) return;
      const node = state.nodes.find(n => n.node_id === t.nodeId);
      const host = node ? (node.hostname || t.nodeId) : t.nodeId;
      if (t.cancelled) {
        el.textContent = `Cancelled ${t.mode} on ${host}`;
        return;
      }
      const rem = Math.max(0, Math.ceil((t.expiresAt - Date.now()) / 1000));
      el.textContent = rem > 0
        ? `${t.mode === 'restart' ? 'Restart' : 'Shutdown'} scheduled on ${host} · ${rem}s remaining`
        : `${t.mode === 'restart' ? 'Restart' : 'Shutdown'} triggered on ${host}`;
    });
  }
  setInterval(tickShutdownCountdowns, 1000);

  function extractSuggestedKillPids(mainText, executedActions) {
    const text = String(mainText || '');
    if (!/\b(kill|terminate|stop|end|close|free|reclaim|taskkill)\b/i.test(text)) return [];
    const found = new Set();
    const patterns = [
      /\b(?:kill|terminate|stop|end)\b[^.\n]{0,40}?\bPID\s*[:#]?\s*(\d{2,7})\b/gi,
      /\bPID\s*[:#]?\s*(\d{2,7})\b/gi,
      /\/PID\s+(\d{2,7})\b/gi
    ];
    for (const rx of patterns) {
      let m;
      while ((m = rx.exec(text)) !== null) {
        const pid = Number(m[1]);
        if (pid >= 10 && pid <= 4194304) found.add(pid);
        if (found.size >= 4) break;
      }
      if (found.size >= 4) break;
    }
    return Array.from(found);
  }

  function renderMeshChat(preserveScroll = false) {
    meshBlockStore.clear();
    applyMeshSessionsLayout();
    renderMeshThreads();
    updateMeshChrome();
    refreshSessionMemoryBadge();
    const thread = activeMeshThread();
    const feed = $('mesh-chat-feed');
    const pol = policyTone(state.mesh.policy);

    if (!thread.messages.length) {
      const disabledAttr = state.models.length ? '' : 'disabled';
      feed.innerHTML = `<div class="mesh-empty">
        <svg width="42" height="42" viewBox="0 0 100 100" aria-hidden="true" style="margin-bottom:10px;">
          <path fill="var(--cream)" d="M49.64,7.00 L50.36,7.00 L56.20,39.20 L73.92,24.79 L75.21,26.08 L60.80,43.80 L93.00,49.64 L93.00,50.36 L60.80,56.20 L75.21,73.92 L73.92,75.21 L56.20,60.80 L50.36,93.00 L49.64,93.00 L43.80,60.80 L26.08,75.21 L24.79,73.92 L39.20,56.20 L7.00,50.36 L7.00,49.64 L39.20,43.80 L24.79,26.08 L26.08,24.79 L43.80,39.20 Z"/>
        </svg>
        <div style="font-size:18px;font-weight:600;color:var(--text);">Mast Operation Mesh · SI Mesh</div>
        <div class="flow-diagram">
          <span class="flow-step brain">1. Brain · Local LLM</span>
          <span class="flow-arrow">&rarr;</span>
          <span class="flow-step target">2. Target · Edge Machine</span>
          <span class="flow-arrow">&rarr;</span>
          <span class="flow-step policy">3. Policy · ${esc(pol.label)}</span>
        </div>
        <div class="prompt-grid">
          ${PROMPT_CARDS.map(c => `<button class="prompt-card" data-mprompt="${esc(c.prompt)}" ${disabledAttr}>
            <div class="prompt-card-head">${ICONS[c.icon]}<span>${esc(c.title)}</span></div>
            <div class="prompt-card-desc">${esc(c.desc)}</div>
          </button>`).join('')}
        </div>
      </div>`;
      return;
    }

    const streamHtml = thread.messages.map((m, msgIdx) => {
      if (m.role === 'user') {
        return `<div class="msg user-wrap">
          <div class="msg-user-label"><strong>Operator</strong><span class="mono">${esc(m.ts || '')}</span></div>
          <div class="msg-user-bubble">${esc(m.text)}</div>
        </div>`;
      }
      const executed = (m.executed_actions || []).map(a => {
        const rawSum = (a.summary || ('exit ' + (a.exit_code ?? 0))).replace(/\s+/g, ' ').trim();
        const shortSum = rawSum.length > 36 ? rawSum.slice(0, 35) + '…' : rawSum;
        const sdKey = `${a.target_node_id}:${a.action_id || 'sd'}`;
        let sdTimer = state.mesh.shutdownTimers[sdKey];
        const livePp = (a.ok && (a.action === 'power.control' || a.action === 'patch.reboot_schedule'))
          ? getActivePendingPower().find(p => p.node_id === a.target_node_id && p.status === 'scheduled')
          : null;
        if (!sdTimer && livePp) {
          const refNowSec = (livePp.localOnly || livePp.cachedFromServer) ? Math.floor(Date.now() / 1000) : (Math.floor(Date.now() / 1000) - state.serverClockOffsetSec);
          const remMs = Math.max(0, (Number(livePp.execute_at_epoch) - refNowSec) * 1000);
          if (remMs > 0) {
            sdTimer = { key: sdKey, nodeId: a.target_node_id, mode: livePp.mode || 'shutdown', expiresAt: Date.now() + remMs, cancelled: false, ppId: livePp.id || 0 };
            state.mesh.shutdownTimers[sdKey] = sdTimer;
          }
        }
        const showSdBanner = sdTimer && !sdTimer.cancelled && (sdTimer.expiresAt > Date.now());
        const nodeObj = state.nodes.find(n => n.node_id === a.target_node_id);
        const hostLbl = nodeObj ? (nodeObj.hostname || a.target_node_id) : (a.target_node_id || '');
        const remSec = showSdBanner ? Math.max(0, Math.ceil((sdTimer.expiresAt - Date.now()) / 1000)) : 0;
        const sdPpId = (livePp && livePp.id) ? livePp.id : (sdTimer && sdTimer.ppId ? sdTimer.ppId : 0);
        const sdBanner = showSdBanner ? `<div class="shutdown-countdown-card">
          <span class="mono" data-sd-key="${esc(sdKey)}" style="font-size:12px;color:var(--danger);font-weight:600;">${sdTimer.mode === 'restart' ? 'Restart' : 'Shutdown'} scheduled on ${esc(hostLbl)} · ${remSec}s remaining</span>
          <button class="btn btn-danger btn-xs" data-cancel-sd-key="${esc(sdKey)}" data-cancel-sd-node="${esc(a.target_node_id)}" data-cancel-sd-pp="${sdPpId}">Cancel ${sdTimer.mode === 'restart' ? 'Restart' : 'Shutdown'}</button>
        </div>` : (sdTimer && sdTimer.cancelled ? `<div class="shutdown-countdown-card" style="border-color:var(--border);">
          <span class="mono" style="font-size:12px;color:var(--text-3);">Cancelled ${esc(sdTimer.mode)} on ${esc(hostLbl)}</span>
        </div>` : '');
        return `<details class="tool-card">
          <summary>
            <span class="tool-card-left">
              <span class="status-badge xs ${a.ok ? 'cream' : 'danger'}">${a.ok ? 'DONE' : 'FAILED'}</span>
              <span class="mono" style="color:var(--text-2)">${esc(a.action)}</span>
              <span style="color:var(--text-3)">on</span>
              <span class="mono" style="color:var(--text-3)">${esc(a.target_node_id || '')}</span>
            </span>
            <span class="tool-card-right">
              <span class="tool-card-summary" title="${esc(rawSum)}">${esc(shortSum)}</span>
              <span class="tool-details-link">Details</span>
            </span>
          </summary>
          <div class="tool-card-body">${esc(a.output || a.error || a.summary || '(no output)')}</div>
        </details>${sdBanner}`;
      }).join('');

      const pending = (m.pending_actions || []).map(p => {
        const stillPending = state.pendingApprovals.some(x => x.action_id === p.action_id);
        const headline = formatPendingHeadline(p);
        const pNodeObj = state.nodes.find(n => n.node_id === p.target_node_id);
        const pHostMeta = pNodeObj
          ? `${pNodeObj.hostname || p.target_node_id}${pNodeObj.ip ? ' · ' + pNodeObj.ip : ''}${pNodeObj.mac_address ? ' · ' + pNodeObj.mac_address : ''}`
          : p.target_node_id;
        const pActorMeta = `Triggered by: ${p.actor || 'SI Agent'} (${p.source || 'chat'})`;
        return `<div class="pending-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <span style="color:var(--text);font-size:13.5px;font-weight:600;">${esc(headline)}</span>
            <span class="status-badge xs ${stillPending ? 'warn' : 'neutral'}">${stillPending ? 'APPROVAL REQUIRED' : 'DECIDED'}</span>
          </div>
          <div class="mono" style="font-size:11.5px;color:var(--text-2);margin-top:4px;">${esc(pActorMeta)} &rarr; Target: ${esc(pHostMeta)}</div>
          <div class="mono" style="font-size:11px;color:var(--text-3);margin-top:3px;">${esc(p.action)} · ${esc(JSON.stringify(p.params || {}))}</div>
          ${stillPending ? `<div style="display:flex;gap:8px;margin-top:10px;">
            <button class="btn btn-primary btn-sm" data-approve-id="${esc(p.action_id)}">Approve &amp; Execute</button>
            <button class="btn btn-danger btn-sm" data-reject-id="${esc(p.action_id)}">Reject</button>
          </div>` : ''}
        </div>`;
      }).join('');

      const rawText = m.text || '';
      let thinkText = '';
      let mainText = rawText;
      const thinkMatch = rawText.match(/^<think>([\s\S]*?)<\/think>\s*([\s\S]*)$/i);
      if (thinkMatch) {
        thinkText = thinkMatch[1].trim();
        mainText = thinkMatch[2].trim();
      }
      const thinkLink = thinkText ? `<details class="reasoning-trace">
        <summary>Reasoning trace <span class="reasoning-chev">&rsaquo;</span></summary>
        <div class="reasoning-body">${esc(thinkText)}</div>
      </details>` : '';

      const actionTargetNode = (m.executed_actions && m.executed_actions[0] && m.executed_actions[0].target_node_id)
        || $('mesh-target').value
        || (state.nodes[0] ? state.nodes[0].node_id : '');
      const killPids = extractSuggestedKillPids(mainText, m.executed_actions);
      const killRow = (killPids.length && actionTargetNode) ? `<div class="inline-action-row" data-kill-host="${msgIdx}">
        ${killPids.map(pid => `<button class="btn btn-xs btn-danger" data-inline-kill-pid="${pid}" data-inline-kill-node="${esc(actionTargetNode)}" data-inline-kill-msg="${msgIdx}">Kill PID ${pid}</button>`).join('')}
      </div><div id="inline-kill-confirm-${msgIdx}"></div>` : '';

      return `<div class="msg assistant">
        <div class="msg-meta">
          <span class="status-badge xs">${esc(m.brain || 'SI Mesh')}</span>
          <span class="mono" style="color:var(--text-3);">&rarr;</span>
          <span class="mono" style="color:var(--text-2);">${esc(m.target || 'Cluster')}</span>
          ${m.elapsed ? `<span class="msg-ts">${esc(m.elapsed)}</span>` : ''}
          <span class="msg-ts">${esc(m.ts || '')}</span>
        </div>
        ${thinkLink}
        <div class="msg-body md-content">${renderMarkdown(mainText)}</div>
        ${killRow}
        ${executed}
        ${pending}
      </div>`;
    }).join('');
    feed.innerHTML = `<div class="chat-stream">${streamHtml}</div>`;
    if (preserveScroll) restoreScrollPos(feed, 'mesh-chat:' + thread.id);
    else feed.scrollTop = feed.scrollHeight;
    hydrateMeshDiagrams(feed);
  }

  async function sendMeshQuery(queryText) {
    if (state.mesh.busy) return;
    const query = (queryText || $('mesh-input').value).trim();
    if (!query) return;
    const model = selectedBrainModel();
    if (!model) return toast('No local AI model available.', 'warn');

    const thread = activeMeshThread();
    const targetName = selectedTargetLabel();
    const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (!thread.messages.length) {
      thread.title = query.slice(0, 34) + (query.length > 34 ? '...' : '');
      thread.targetLabel = targetName;
      thread.createdAt = nowStr;
      state.mesh.controlsCollapsed = true;
    }

    thread.messages.push({ role: 'user', text: query, ts: nowStr });
    $('mesh-input').value = '';
    $('mesh-input').style.height = 'auto';
    saveMeshThreads();
    scheduleSaveUiState(true);

    state.mesh.busy = true;
    state.mesh.abortCtrl = new AbortController();
    const t0 = performance.now();
    $('mesh-live-status').classList.remove('hidden');
    $('mesh-live-text').textContent = `Running ${cleanModelName(model)} targeting ${targetName}...`;
    $('mesh-live-timer').textContent = '0.0s';
    state.mesh.liveTimer = setInterval(() => {
      $('mesh-live-timer').textContent = ((performance.now() - t0) / 1000).toFixed(1) + 's';
    }, 100);
    renderMeshChat();

    try {
      const payload = {
        query,
        model_id: model.id,
        runtime: model.runtime || '',
        endpoint_url: model.endpoint_url || '',
        compute_node_id: model.compute_node_id || 'master',
        scope_node_id: $('mesh-target').value || '',
        policy_mode: state.mesh.policy || 'hybrid',
        attach_screenshot: state.mesh.attachScreen,
        session_id: thread.id
      };
      const r = await api('/api/mesh/query', { method: 'POST', body: JSON.stringify(payload), signal: state.mesh.abortCtrl.signal });
      const elapsed = ((performance.now() - t0) / 1000).toFixed(1) + 's';
      const execList = r.ok ? (r.data.executed_actions || []) : [];
      startShutdownCountdownIfNeeded(execList);
      if (window.__mastApplyAiActions) window.__mastApplyAiActions(execList);
      thread.messages.push({
        role: 'assistant',
        brain: `${model.compute_hostname || 'Master'} · ${cleanModelName(model)}`,
        target: targetName,
        policy: state.mesh.policy || 'hybrid',
        elapsed,
        ts: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        text: r.ok ? (r.data.answer || r.data.summary || '(empty response)') : ('Error: ' + (r.data.error || `HTTP ${r.status}`)),
        executed_actions: execList,
        pending_actions: r.ok ? (r.data.pending_actions || []) : []
      });
      await Promise.all([fetchApprovals(), fetchAudit(), fetchPendingPower()]);
    } catch (e) {
      if (e.name === 'AbortError') {
        thread.messages.push({ role: 'assistant', brain: cleanModelName(model), target: targetName, ts: nowStr, text: 'Request cancelled by operator.' });
        toast('Agent request cancelled', 'warn');
      } else {
        thread.messages.push({ role: 'assistant', brain: cleanModelName(model), target: targetName, ts: nowStr, text: 'Request failed: ' + e.message });
      }
    } finally {
      clearInterval(state.mesh.liveTimer);
      state.mesh.liveTimer = null;
      state.mesh.abortCtrl = null;
      state.mesh.busy = false;
      $('mesh-live-status').classList.add('hidden');
      saveMeshThreads();
      renderMeshChat();
    }
  }

  const chipStrip = $('mesh-chip-strip');
  chipStrip.innerHTML = PROMPT_CARDS.map(c => `<button class="chip" data-mprompt="${esc(c.prompt)}">${ICONS[c.icon]}<span>${esc(c.title)}</span></button>`).join('');
  let chipDragDown = false, chipDragMoved = false, chipStartX = 0, chipStartScroll = 0;
  chipStrip.addEventListener('wheel', (e) => {
    if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
      e.preventDefault();
      chipStrip.scrollLeft += e.deltaY;
    }
  }, { passive: false });
  chipStrip.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    chipDragDown = true;
    chipDragMoved = false;
    chipStartX = e.clientX;
    chipStartScroll = chipStrip.scrollLeft;
  });
  window.addEventListener('pointermove', (e) => {
    if (!chipDragDown) return;
    const dx = e.clientX - chipStartX;
    if (Math.abs(dx) > 4) {
      chipDragMoved = true;
      chipStrip.classList.add('dragging');
      chipStrip.scrollLeft = chipStartScroll - dx;
    }
  });
  window.addEventListener('pointerup', () => {
    chipDragDown = false;
    chipStrip.classList.remove('dragging');
  });
  chipStrip.onclick = (e) => {
    if (chipDragMoved) { chipDragMoved = false; return; }
    const b = e.target.closest('[data-mprompt]');
    if (b) sendMeshQuery(b.dataset.mprompt);
  };
  $('mesh-chat-feed').onclick = (e) => {
    const mp = e.target.closest('[data-mprompt]'); if (mp) { sendMeshQuery(mp.dataset.mprompt); return; }
    const cp = e.target.closest('[data-md-copy]');
    if (cp) {
      const src = meshBlockStore.get(cp.dataset.mdCopy) || '';
      navigator.clipboard?.writeText(src).then(() => toast('Copied to clipboard', 'ok')).catch(() => {});
      return;
    }
    const tog = e.target.closest('[data-md-toggle-src]');
    if (tog) {
      const card = tog.closest('.md-diagram-card');
      if (card) {
        const canvas = card.querySelector('.md-diagram-canvas');
        const pre = card.querySelector('.md-diagram-src');
        const showingSrc = !pre.classList.contains('hidden');
        pre.classList.toggle('hidden', showingSrc);
        canvas.classList.toggle('hidden', !showingSrc);
        tog.textContent = showingSrc ? 'Source' : 'Preview';
      }
      return;
    }
    const exp = e.target.closest('[data-md-expand]');
    if (exp) {
      const card = exp.closest('.md-diagram-card');
      const canvas = card?.querySelector('.md-diagram-canvas');
      if (canvas) {
        openDialog({
          title: card.querySelector('.md-diagram-label')?.textContent || 'Diagram',
          large: true,
          bodyHtml: `<div style="display:flex;align-items:center;justify-content:center;min-height:100%;padding:12px 0;border-top:1px solid var(--divider);background:transparent;overflow:auto;">${canvas.innerHTML}</div>`,
          buttons: [{ label: 'Close' }]
        });
      }
      return;
    }
    const execInlineKill = async (nodeId, pid, slotEl) => {
      if (slotEl) slotEl.innerHTML = `<div class="inline-kill-confirm" style="border-color:var(--border);"><span class="mono" style="font-size:12px;color:var(--text-3);">Terminating PID ${pid} on ${esc(nodeId)}...</span></div>`;
      try {
        const r = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'process.kill', params: { pid } }) });
        if (r.ok && r.data.ok) {
          toast(`Terminated PID ${pid} on ${nodeId}`, 'ok');
          if (slotEl) slotEl.innerHTML = `<div class="inline-kill-confirm" style="border-color:var(--border);"><span class="mono" style="font-size:12px;color:var(--cream);">DONE · Killed PID ${pid} on ${esc(nodeId)}</span></div>`;
          fetchAudit();
        } else {
          const err = r.data.error || `HTTP ${r.status}`;
          toast(err, 'danger');
          if (slotEl) slotEl.innerHTML = `<div class="inline-kill-confirm" style="border-color:var(--danger);"><span class="mono" style="font-size:12px;color:var(--danger);">FAILED · ${esc(err)}</span></div>`;
        }
      } catch (err) {
        toast('Kill failed: ' + err.message, 'danger');
      }
    };
    const ik = e.target.closest('[data-inline-kill-pid]');
    if (ik) {
      const pid = Number(ik.dataset.inlineKillPid);
      const nodeId = ik.dataset.inlineKillNode;
      const slot = $('inline-kill-confirm-' + ik.dataset.inlineKillMsg);
      if (state.mesh.policy === 'autonomous') {
        execInlineKill(nodeId, pid, slot);
      } else if (slot) {
        slot.innerHTML = `<div class="inline-kill-confirm">
          <div style="font-size:12.5px;color:var(--text);">
            <strong style="color:var(--warn);">APPROVAL REQUIRED</strong> · Kill <span class="mono">PID ${pid}</span> on <span class="mono">${esc(nodeId)}</span>?
          </div>
          <div style="display:flex;gap:8px;">
            <button class="btn btn-danger btn-xs" data-confirm-kill-pid="${pid}" data-confirm-kill-node="${esc(nodeId)}" data-confirm-kill-msg="${esc(ik.dataset.inlineKillMsg)}">Approve Kill</button>
            <button class="btn btn-xs" data-cancel-kill-msg="${esc(ik.dataset.inlineKillMsg)}">Cancel</button>
          </div>
        </div>`;
      }
      return;
    }
    const ckp = e.target.closest('[data-confirm-kill-pid]');
    if (ckp) {
      execInlineKill(ckp.dataset.confirmKillNode, Number(ckp.dataset.confirmKillPid), $('inline-kill-confirm-' + ckp.dataset.confirmKillMsg));
      return;
    }
    const ckc = e.target.closest('[data-cancel-kill-msg]');
    if (ckc) {
      const slot = $('inline-kill-confirm-' + ckc.dataset.cancelKillMsg);
      if (slot) slot.innerHTML = '';
      return;
    }
    const csd = e.target.closest('[data-cancel-sd-key]');
    if (csd) {
      const sdKey = csd.dataset.cancelSdKey;
      const nodeId = csd.dataset.cancelSdNode;
      const ppId = Number(csd.dataset.cancelSdPp) || 0;
      csd.disabled = true;
      csd.textContent = 'Cancelling...';
      cancelPendingPowerById(ppId, nodeId, sdKey).then(ok => {
        if (!ok) {
          csd.disabled = false;
          csd.textContent = 'Cancel Shutdown';
        }
      });
      return;
    }
    const app = e.target.closest('[data-approve-id]'); if (app) { decideApproval(app.dataset.approveId, true); return; }
    const rej = e.target.closest('[data-reject-id]'); if (rej) decideApproval(rej.dataset.rejectId, false);
  };

  $('mesh-send-btn').onclick = () => sendMeshQuery();
  $('mesh-cancel-btn').onclick = () => { if (state.mesh.abortCtrl) state.mesh.abortCtrl.abort(); };
  $('mesh-input').addEventListener('input', () => {
    const ta = $('mesh-input');
    ta.style.height = 'auto';
    ta.style.height = Math.min(150, ta.scrollHeight) + 'px';
  });
  $('mesh-input').addEventListener('focus', () => {
    if (activeMeshThread()?.messages.length && !state.mesh.showChipsOnChat) {
      state.mesh.showChipsOnChat = true;
      updateMeshChrome();
    }
  });
  $('mesh-prompts-toggle').onclick = () => {
    state.mesh.showChipsOnChat = !state.mesh.showChipsOnChat;
    updateMeshChrome();
  };
  $('mesh-more-btn').onclick = (e) => {
    e.stopPropagation();
    const menu = $('mesh-more-menu');
    const willOpen = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !willOpen);
    $('mesh-more-btn').setAttribute('aria-expanded', String(willOpen));
  };
  document.addEventListener('click', (e) => {
    const menu = $('mesh-more-menu');
    if (menu && !menu.classList.contains('hidden') && !e.target.closest('.mesh-more-wrap')) {
      menu.classList.add('hidden');
      $('mesh-more-btn')?.setAttribute('aria-expanded', 'false');
    }
  });
  $('mesh-more-rescan').onclick = () => {
    $('mesh-more-menu').classList.add('hidden');
    rescanModelsAction();
  };
  $('mesh-input').onkeydown = (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMeshQuery(); } };

  $('mesh-brain').onchange = () => {
    const m = selectedBrainModel();
    state.mesh.brainKey = modelKey(m);
    updateMeshChrome();
    scheduleSaveUiState();
  };
  $('mesh-target').onchange = () => {
    state.mesh.targetNodeId = $('mesh-target').value;
    if (state.mesh.policy === 'autonomous' && !$('mesh-target').value) {
      setMeshPolicy('autonomous');
    } else updateMeshChrome();
    scheduleSaveUiState();
  };
  $('mesh-policy-seg').onclick = (e) => {
    const b = e.target.closest('.seg-btn'); if (b) setMeshPolicy(b.dataset.policy);
  };
  $('mesh-screen-toggle').onclick = () => {
    state.mesh.attachScreen = !state.mesh.attachScreen;
    $('mesh-screen-toggle').classList.toggle('active', state.mesh.attachScreen);
    $('mesh-screen-label').textContent = 'Vision: ' + (state.mesh.attachScreen ? 'On' : 'Off');
    updateMeshChrome();
  };
  $('mesh-expand-controls').onclick = () => { state.mesh.controlsCollapsed = false; updateMeshChrome(); };
  $('mesh-collapse-controls').onclick = () => { state.mesh.controlsCollapsed = true; updateMeshChrome(); };
  function toggleMeshSessions() {
    state.mesh.sessionsCollapsed = !state.mesh.sessionsCollapsed;
    try { localStorage.setItem('mass_sessions_collapsed', state.mesh.sessionsCollapsed ? '1' : '0'); } catch (_) {}
    applyMeshSessionsLayout();
  }
  $('mesh-toggle-sessions').onclick = toggleMeshSessions;
  $('mesh-close-sessions').onclick = toggleMeshSessions;
  $('mesh-mem-btn').onclick = openSessionMemoryModal;

  async function rescanModelsAction() {
    toast('Scanning Master and Edge-Node AI runtimes...');
    await fetchMeshModels();
    toast(`Discovered ${state.models.length} model(s)`, state.models.length ? 'ok' : 'warn');
  }
  $('mesh-rescan-btn').onclick = rescanModelsAction;
  $('alert-rescan-btn').onclick = rescanModelsAction;
  $('alert-settings-btn').onclick = () => switchView('settings');

  $('mesh-new-chat').onclick = () => {
    const id = 'c_' + Date.now();
    state.mesh.threads.unshift({ id, title: 'New Session', targetLabel: selectedTargetLabel(), createdAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), messages: [] });
    state.mesh.activeThreadId = id;
    state.mesh.controlsCollapsed = false;
    saveMeshThreads();
    renderMeshChat();
  };
  $('mesh-clear-btn').onclick = () => {
    $('mesh-more-menu')?.classList.add('hidden');
    const thread = activeMeshThread();
    if (!thread.messages.length) return;
    openDialog({
      title: 'Clear Session Messages',
      bodyHtml: `<p style="color:var(--muted);">Clear all messages in <strong style="color:var(--text)">${esc(thread.title)}</strong>? This cannot be undone.</p>`,
      buttons: [{ label: 'Cancel' }, { label: 'Clear Chat', cls: 'btn-danger-solid', onClick: async (close) => {
        thread.messages = [];
        state.mesh.controlsCollapsed = false;
        await api('/api/mesh/memory/clear', { method: 'POST', body: JSON.stringify({ session_id: thread.id }) }).catch(() => {});
        saveMeshThreads(); renderMeshChat(); close();
      }}]
    });
  };
  $('mesh-threads-list').onclick = (e) => {
    const ren = e.target.closest('[data-ren-thread]');
    if (ren) {
      e.stopPropagation();
      const t = state.mesh.threads.find(x => x.id === ren.dataset.renThread); if (!t) return;
      openDialog({
        title: 'Rename Session',
        bodyHtml: `<label class="field-label">Session Title</label><input id="dlg-ren-chat" class="input" value="${esc(t.title)}">`,
        buttons: [{ label: 'Cancel' }, { label: 'Save', cls: 'btn-primary', onClick: (close) => {
          const val = $('dlg-ren-chat').value.trim(); if (val) { t.title = val; saveMeshThreads(); renderMeshChat(); } close();
        }}]
      });
      return;
    }
    const del = e.target.closest('[data-del-thread]');
    if (del) {
      e.stopPropagation();
      const id = del.dataset.delThread;
      api('/api/mesh/memory/clear', { method: 'POST', body: JSON.stringify({ session_id: id }) }).catch(() => {});
      state.mesh.threads = state.mesh.threads.filter(t => t.id !== id);
      if (!state.mesh.threads.length) state.mesh.threads = [{ id: 'c_' + Date.now(), title: 'New Session', targetLabel: 'Cluster', createdAt: '', messages: [] }];
      if (state.mesh.activeThreadId === id) state.mesh.activeThreadId = state.mesh.threads[0].id;
      saveMeshThreads(); renderMeshChat(); return;
    }
    const it = e.target.closest('[data-thread]');
    if (it) { state.mesh.activeThreadId = it.dataset.thread; state.mesh.controlsCollapsed = activeMeshThread().messages.length > 0; renderMeshChat(); }
  };

  async function decideApproval(actionId, approve) {
    const r = await api('/api/approvals/decide', { method: 'POST', body: JSON.stringify({ action_id: actionId, approve }) });
    if (r.ok && r.data.ok) {
      toast(approve ? 'Action approved and executed' : 'Action rejected', approve ? 'ok' : 'warn');
      if (approve && r.data.executed_action) {
        const execRec = r.data.executed_action;
        startShutdownCountdownIfNeeded([execRec]);
        if (window.__mastApplyAiActions) window.__mastApplyAiActions([execRec]);
        state.mesh.threads.forEach(t => {
          (t.messages || []).forEach(m => {
            if ((m.pending_actions || []).some(p => p.action_id === actionId)) {
              if (!m.executed_actions) m.executed_actions = [];
              m.executed_actions.push(execRec);
            }
          });
        });
        saveMeshThreads();
      }
    } else toast(r.data.error || 'Decision failed', 'danger');
    await Promise.all([fetchApprovals(), fetchAudit(), fetchPendingPower()]);
    renderMeshChat(true);
  }


  function renderApprovals() {
    const pend = $('approvals-pending-list');
    pend.innerHTML = state.pendingApprovals.length ? state.pendingApprovals.map(p => `<div class="card" style="border-color:var(--warn-border);">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:6px;">
        <div class="mono" style="font-size:13.5px;color:var(--warn);font-weight:600;">${esc(p.action)} &rarr; ${esc(p.target_node_id)}</div>
        <span class="status-badge warn">${esc(p.action_id)}</span>
      </div>
      <div style="margin-bottom:8px;">${esc(p.description || '')}</div>
      <pre class="mono" style="font-size:12px;color:var(--muted);white-space:pre-wrap;padding:10px 0 0;margin:8px 0 10px;border-top:1px solid var(--divider);background:transparent;">${esc(JSON.stringify(p.params || {}, null, 2))}</pre>
      <div style="display:flex;gap:8px;">
        <button class="btn btn-ok btn-sm" data-approve-id="${esc(p.action_id)}">Approve &amp; Execute</button>
        <button class="btn btn-danger btn-sm" data-reject-id="${esc(p.action_id)}">Reject</button>
      </div>
    </div>`).join('') : `<div class="card" style="color:var(--muted);">No pending agent actions awaiting approval.</div>`;

    $('approvals-recent-tbody').innerHTML = state.recentApprovals.length ? state.recentApprovals.map(a => `<tr>
      <td class="mono">${esc(a.action_id || '-')}</td><td class="mono">${esc(a.target_node_id || '-')}</td><td class="mono">${esc(a.action || '-')}</td>
      <td>${a.ok ? '' : '<span class="status-badge xs danger">FAILED</span>'}</td>
      <td style="color:var(--text-3);">${esc(a.summary || a.error || '-')}</td>
    </tr>`).join('') : `<tr><td colspan="5" style="color:var(--text-3);padding:16px;">No recent agent actions recorded.</td></tr>`;
  }
  $('approvals-pending-list').onclick = (e) => {
    const app = e.target.closest('[data-approve-id]'); if (app) decideApproval(app.dataset.approveId, true);
    const rej = e.target.closest('[data-reject-id]'); if (rej) decideApproval(rej.dataset.rejectId, false);
  };
  $('approvals-refresh-btn').onclick = fetchApprovals;


  function renderSettings() {
    const s = state.settings; if (!s) return;
    const m = s.master || {};
    $('set-master-kv').innerHTML = [
      ['Version', m.version || 'V6.0.0'], ['Hostname', m.hostname || '-'], ['LAN IP', m.ip || '-'],
      ['MAC Address', m.mac || '-'], ['Machine ID', (m.machine_id || '-').slice(0, 24)],
      ['Nodes', `${m.active_nodes || 0} active (no device limit)`],
      ['Edition', 'Free & Open Source (GNU AGPLv3, no license key)'],
      ['Android Pairing', m.paired_device ? 'Paired' : 'Not paired'],
      ['WebUI Endpoint', `${m.webui_bind || '127.0.0.1'}:${m.webui_port || 6280}`],
      ['Command Authority', 'ECDSA P-256 + mTLS']
    ].map(([k, v]) => `<div class="info-kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`).join('');

    const sw = $('set-full-access-switch');
    sw.classList.toggle('on', !!s.full_access);
    sw.setAttribute('aria-checked', String(!!s.full_access));

    const gc = s.llm_config || {};
    if (document.activeElement !== $('set-num-ctx') && !Object.prototype.hasOwnProperty.call(dirtySettingsDrafts, 'set-num-ctx')) $('set-num-ctx').value = gc.num_ctx ?? 0;
    if (document.activeElement !== $('set-max-tokens') && !Object.prototype.hasOwnProperty.call(dirtySettingsDrafts, 'set-max-tokens')) $('set-max-tokens').value = gc.max_tokens ?? 0;
    if (document.activeElement !== $('set-temp') && !Object.prototype.hasOwnProperty.call(dirtySettingsDrafts, 'set-temp')) $('set-temp').value = gc.temperature ?? 0.2;
    if (document.activeElement !== $('set-ai-endpoints') && !Object.prototype.hasOwnProperty.call(dirtySettingsDrafts, 'set-ai-endpoints')) $('set-ai-endpoints').value = (s.ai_endpoints || []).join('\n');
  }

  function renderAudit() {
    const q = $('audit-filter').value.trim().toLowerCase();
    const list = state.auditEntries.filter(r => !q || (r.actor || '').toLowerCase().includes(q) || (r.action || '').toLowerCase().includes(q) || (r.target || '').toLowerCase().includes(q) || (r.result || '').toLowerCase().includes(q));
    $('audit-tbody').innerHTML = list.length ? list.map(r => {
      const ok = r.result === 'ok', rej = (r.result || '').includes('reject') || (r.result || '').includes('fail') || (r.result || '').includes('err');
      const statusCell = ok
        ? ''
        : `<span class="status-badge xs ${rej ? 'danger' : 'warn'}">${esc(r.result || '-')}</span>`;
      return `<tr>
        <td class="mono" style="color:var(--text-4);font-size:12px;">${esc(r.timestamp || '-')}</td>
        <td class="mono" style="color:var(--text-3);">${esc(r.actor || '-')}</td>
        <td class="mono" style="font-size:12.5px;color:var(--text);">${esc(r.action || '-')}</td>
        <td class="mono" style="color:var(--text-3);">${esc(r.target || '-')}</td>
        <td>${statusCell}</td>
      </tr>`;
    }).join('') : `<tr><td colspan="5" style="color:var(--text-3);padding:16px;">No audit entries match filter.</td></tr>`;
  }

  $('theme-seg').onclick = (e) => {
    const b = e.target.closest('.seg-btn');
    if (!b) return;
    applyTheme(b.dataset.themeVal);
    renderMeshChat();
  };

  $('set-full-access-switch').onclick = async () => {
    const next = !(state.settings && state.settings.full_access);
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify({ full_access: next }) });
    if (r.ok) { state.settings = r.data; fetchSettings(); fetchAudit(); toast(`AI Policy: ${next ? 'Full Access' : 'Restricted'}`, next ? 'warn' : 'ok'); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('set-save-llm').onclick = async () => {
    const nctx = Number($('set-num-ctx').value);
    const nmax = Number($('set-max-tokens').value);
    const llm_config = {
      num_ctx: Number.isFinite(nctx) && nctx >= 0 ? nctx : 0,
      max_tokens: Number.isFinite(nmax) && nmax >= 0 ? nmax : 0,
      temperature: Number($('set-temp').value)
    };
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify({ llm_config }) });
    if (r.ok) {
      delete dirtySettingsDrafts['set-num-ctx'];
      delete dirtySettingsDrafts['set-max-tokens'];
      delete dirtySettingsDrafts['set-temp'];
      state.settings = r.data; renderSettings(); fetchAudit(); scheduleSaveUiState(true); toast('Generation settings saved', 'ok');
    } else toast(r.data.error || 'Failed', 'danger');
  };
  $('set-save-pw').onclick = async () => {
    const current_password = $('set-cur-pw').value;
    const new_password = $('set-new-pw').value;
    if (new_password.length < 12) return toast('New password must be at least 12 characters (letters + digits)', 'warn');
    const r = await api('/api/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password, new_password }) });
    if (r.ok && r.data.ok) {
      $('set-cur-pw').value = ''; $('set-new-pw').value = '';
      state.passwordConfigured = true;
      toast('Master WebUI password updated', 'ok');
      fetchAudit();
    } else toast(r.data.error || 'Failed to update password', 'danger');
  };
  $('set-save-endpoints').onclick = async () => {
    const eps = $('set-ai-endpoints').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify({ ai_endpoints: eps }) });
    if (r.ok) {
      delete dirtySettingsDrafts['set-ai-endpoints'];
      state.settings = r.data; scheduleSaveUiState(true); toast('Endpoints saved — rescanning mesh...', 'ok'); await fetchMeshModels(); fetchAudit();
    } else toast(r.data.error || 'Failed', 'danger');
  };
  $('audit-filter').oninput = renderAudit;
  $('audit-limit').onchange = fetchAudit;
  $('audit-refresh-btn').onclick = fetchAudit;


  function formatCountdownMmSs(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const m = Math.floor(s / 60), r = s % 60;
    return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
  }

  async function fetchPendingPower() {
    const r = await api('/api/fleet/pending-power').catch(() => ({ ok: false, data: {} }));
    if (r.ok) {
      state.serverPendingPowerSupported = true;
      if (r.data.now_epoch) {
        state.serverClockOffsetSec = Math.floor(Date.now() / 1000) - Number(r.data.now_epoch);
      }
      const serverList = (r.data.pending_power || []).filter(p => p.status === 'scheduled');
      state.pendingPower = serverList;

      const nowSec = Math.floor(Date.now() / 1000);
      const serverKeys = new Set(serverList.map(p => `${p.node_id}:${p.mode}`));
      const recentLocal = (state.localPendingPower || []).filter(lp => {
        if (!lp || !lp.localOnly) return false;
        const key = `${lp.node_id}:${lp.mode}`;
        return !serverKeys.has(key) && (nowSec - Number(lp.created_at_epoch || 0)) < 6 && Number(lp.execute_at_epoch) > nowSec;
      });
      const mirrored = serverList.map(pp => Object.assign({}, pp, {
        execute_at_epoch: Number(pp.execute_at_epoch) + (Number(state.serverClockOffsetSec) || 0),
        localOnly: false,
        cachedFromServer: true
      }));
      state.localPendingPower = mirrored.concat(recentLocal);

      const serverNow = nowSec - (Number(state.serverClockOffsetSec) || 0);
      Object.values(state.mesh.shutdownTimers || {}).forEach(t => {
        if (!t || t.cancelled) return;
        const match = serverList.find(p => p.node_id === t.nodeId && p.mode === t.mode);
        if (match) {
          const remMs = Math.max(0, (Number(match.execute_at_epoch) - serverNow) * 1000);
          t.expiresAt = Date.now() + remMs;
          t.ppId = match.id;
        }
      });
      savePendingPowerCache();
    }
    renderPendingPowerBanner();
    renderDashboard();
    if (state.activeView === 'mesh') renderMeshChat(true);
  }

  function renderPendingPowerBanner() {
    const host = $('pending-power-banner');
    if (!host) return;
    const list = getActivePendingPower();
    if (!list.length) {
      host.classList.add('hidden');
      host.innerHTML = '';
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const serverNow = nowSec - state.serverClockOffsetSec;
    host.classList.remove('hidden');
    host.innerHTML = list.map(pp => {
      const refNow = (pp.localOnly || pp.cachedFromServer) ? nowSec : serverNow;
      const rem = Math.max(0, Math.round(Number(pp.execute_at_epoch) - refNow));
      const nObj = state.nodes.find(n => n.node_id === pp.node_id);
      const label = nObj ? `${nObj.hostname || pp.node_id} (${pp.node_id})` : pp.node_id;
      const modeLbl = pp.mode === 'restart' ? 'RESTART' : 'SHUTDOWN';
      const remKey = pp.id ? String(pp.id) : `local:${pp.node_id}:${pp.mode}`;
      return `<div class="pp-row">
        <div class="pp-info">
          <span class="status-badge xs danger">${modeLbl} SCHEDULED</span>
          <strong>${esc(label)}</strong>
          <span class="pp-countdown" data-pp-rem="${esc(remKey)}">${formatCountdownMmSs(rem)}</span>
          <span class="mono" style="font-size:11.5px;color:var(--text-3);">approved by ${esc(pp.approver || pp.actor || 'operator')} · ${esc(pp.source || 'gate')}</span>
        </div>
        <button class="btn btn-danger btn-xs" data-pp-cancel="${pp.id || 0}" data-pp-node="${esc(pp.node_id)}" data-pp-mode="${esc(pp.mode || '')}">Cancel ${modeLbl}</button>
      </div>`;
    }).join('');
  }

  async function cancelPendingPowerById(id, nodeId, sdKey = '') {
    const numId = Number(id) || 0;
    let ok = false;
    let msg = '';
    try {
      if (numId > 0) {
        const r = await api('/api/fleet/pending-power/cancel', {
          method: 'POST',
          body: JSON.stringify({ id: numId, node_id: nodeId || '' })
        });
        if (r.ok && r.data.ok) {
          ok = true;
          msg = r.data.already_closed ? 'Power action already closed' : `Cancelled scheduled power action on ${nodeId || ('#' + numId)}`;
        } else if (r.status === 404 && nodeId) {
          const fb = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'power.control', params: { mode: 'cancel' } }) });
          if (fb.ok && fb.data.ok) { ok = true; msg = `Cancelled scheduled power action on ${nodeId}`; }
          else msg = (fb.data && fb.data.error) || 'Cancel request failed';
        } else {
          msg = (r.data && (r.data.summary || r.data.error)) || 'Cancel request failed';
        }
      } else if (nodeId) {
        let r = state.serverPendingPowerSupported
          ? await api('/api/fleet/pending-power/cancel', { method: 'POST', body: JSON.stringify({ id: 0, node_id: nodeId }) })
          : { ok: false, status: 404, data: {} };
        if (r.ok && r.data.ok) {
          ok = true;
          msg = `Cancelled scheduled power action on ${nodeId}`;
        } else {
          const fb = await api('/api/node/action', { method: 'POST', body: JSON.stringify({ node_id: nodeId, action: 'power.control', params: { mode: 'cancel' } }) });
          if (fb.ok && fb.data.ok) { ok = true; msg = `Cancelled scheduled power action on ${nodeId}`; }
          else msg = (fb.data && fb.data.error) || (r.data && r.data.error) || 'Cancel request failed';
        }
      }
    } catch (e) {
      msg = 'Cancel failed: ' + e.message;
    }

    if (ok) {
      if (sdKey && state.mesh.shutdownTimers[sdKey]) {
        state.mesh.shutdownTimers[sdKey].cancelled = true;
        state.mesh.shutdownTimers[sdKey].cancelledAt = Date.now();
      }
      if (nodeId) clearPowerForNode(nodeId);
      else { savePendingPowerCache(); renderPendingPowerBanner(); renderDashboard(); }
      if (state.activeView === 'mesh') renderMeshChat(true);
      toast(msg, 'ok');
    } else {
      toast(msg || 'Cancel request failed', 'danger');
    }
    fetchPendingPower().catch(() => {});
    fetchAudit().catch(() => {});
    return ok;
  }

  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-pp-cancel]');
    if (!btn) return;
    e.stopPropagation();
    btn.disabled = true;
    btn.textContent = 'Cancelling...';
    cancelPendingPowerById(btn.dataset.ppCancel, btn.dataset.ppNode).then(ok => {
      if (!ok) {
        btn.disabled = false;
        btn.textContent = 'Cancel';
      }
    });
  });

  setInterval(() => {
    const list = getActivePendingPower();
    if (!list.length) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const serverNow = nowSec - state.serverClockOffsetSec;
    let anyZero = false;
    list.forEach(pp => {
      const refNow = (pp.localOnly || pp.cachedFromServer) ? nowSec : serverNow;
      const rem = Math.max(0, Math.round(Number(pp.execute_at_epoch) - refNow));
      if (rem === 0) anyZero = true;
      const remKey = pp.id ? String(pp.id) : `local:${pp.node_id}:${pp.mode}`;
      const safeKey = remKey.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      document.querySelectorAll(`[data-pp-rem="${safeKey}"]`).forEach(el => {
        el.textContent = formatCountdownMmSs(rem);
      });
    });
    if (anyZero) {
      savePendingPowerCache();
      renderPendingPowerBanner();
      fetchPendingPower().catch(() => {});
    }
  }, 1000);

  function formatCountdownMmSs(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const m = Math.floor(s / 60), r = s % 60;
    return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
  }

  async function fetchPendingPower() {
    const r = await api('/api/fleet/pending-power');
    if (!r.ok) return;
    if (r.data.now_epoch) {
      state.serverClockOffsetSec = Math.floor(Date.now() / 1000) - Number(r.data.now_epoch);
    }
    state.pendingPower = (r.data.pending_power || []).filter(p => p.status === 'scheduled');
    renderPendingPowerBanner();
    renderDashboard();
  }

  function renderPendingPowerBanner() {
    const host = $('pending-power-banner');
    if (!host) return;
    const list = state.pendingPower || [];
    if (!list.length) {
      host.classList.add('hidden');
      host.innerHTML = '';
      return;
    }
    const serverNow = Math.floor(Date.now() / 1000) - state.serverClockOffsetSec;
    host.classList.remove('hidden');
    host.innerHTML = list.map(pp => {
      const rem = Math.max(0, Math.round(Number(pp.execute_at_epoch) - serverNow));
      const nObj = state.nodes.find(n => n.node_id === pp.node_id);
      const label = nObj ? `${nObj.hostname || pp.node_id} (${pp.node_id})` : pp.node_id;
      const modeLbl = pp.mode === 'restart' ? 'RESTART' : 'SHUTDOWN';
      return `<div class="pp-row">
        <div class="pp-info">
          <span class="status-badge xs danger">${modeLbl} SCHEDULED</span>
          <strong>${esc(label)}</strong>
          <span class="pp-countdown" data-pp-rem="${pp.id}">${formatCountdownMmSs(rem)}</span>
          <span class="mono" style="font-size:11.5px;color:var(--text-3);">approved by ${esc(pp.approver || pp.actor || 'operator')} · ${esc(pp.source || 'gate')}</span>
        </div>
        <button class="btn btn-danger btn-xs" data-pp-cancel="${pp.id}" data-pp-node="${esc(pp.node_id)}">Cancel ${modeLbl}</button>
      </div>`;
    }).join('');
  }

  async function cancelPendingPowerById(id, nodeId) {
    const r = await api('/api/fleet/pending-power/cancel', {
      method: 'POST',
      body: JSON.stringify({ id: Number(id) || 0, node_id: nodeId || '' })
    });
    if (r.ok && r.data.ok) {
      toast(r.data.already_closed ? 'Power action already closed' : `Cancelled scheduled power action on ${nodeId || ('#' + id)}`, 'ok');
    } else {
      toast((r.data && (r.data.summary || r.data.error)) || 'Cancel request failed', 'danger');
    }
    await fetchPendingPower();
    fetchAudit().catch(() => {});
  }

  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-pp-cancel]');
    if (!btn) return;
    e.stopPropagation();
    cancelPendingPowerById(btn.dataset.ppCancel, btn.dataset.ppNode);
  });

  setInterval(() => {
    if (!state.pendingPower || !state.pendingPower.length) return;
    const serverNow = Math.floor(Date.now() / 1000) - state.serverClockOffsetSec;
    let anyZero = false;
    state.pendingPower.forEach(pp => {
      const rem = Math.max(0, Math.round(Number(pp.execute_at_epoch) - serverNow));
      if (rem === 0) anyZero = true;
      document.querySelectorAll(`[data-pp-rem="${pp.id}"]`).forEach(el => {
        el.textContent = formatCountdownMmSs(rem);
      });
    });
    if (anyZero) fetchPendingPower().catch(() => {});
  }, 1000);

  async function fetchRmmAlertBadge() {
    const r = await api('/api/rmm/alerts?status=open');
    if (!r.ok) return;
    const cnt = (r.data.alerts || []).length;
    setNavCount('nav-alerts-badge', cnt, `${cnt} open RMM ${cnt === 1 ? 'alert' : 'alerts'}`);
  }

  function updateOperatorBadge(username, role) {
    const el = $('sidebar-role-label');
    if (el) el.textContent = `${username || 'admin'} · ${role || 'admin'}`;
  }

  let rmmTenantCache = { organizations: [], clients: [], sites: [], groups: [], node_tenants: {} };
  let rmmPoliciesCache = [];

  async function loadRmmTenantsView() {
    const [tr, pr] = await Promise.all([api('/api/rmm/tenants'), api('/api/rmm/policies')]);
    if (tr.ok) rmmTenantCache = tr.data;
    if (pr.ok) rmmPoliciesCache = pr.data.policies || [];
    renderRmmTenants();
    renderRmmPolicies();
  }

  function fillSel(id, items, valKey, labelFn) {
    const sel = $(id); if (!sel) return;
    const prev = sel.value || savedSelectValues[id] || '';
    sel.innerHTML = items.map(x => `<option value="${esc(x[valKey])}">${esc(labelFn(x))}</option>`).join('') || '<option value="">None</option>';
    if (prev && items.some(x => String(x[valKey]) === String(prev))) sel.value = prev;
  }

  function renderRmmTenants() {
    const orgs = rmmTenantCache.organizations || [];
    const clients = rmmTenantCache.clients || [];
    const sites = rmmTenantCache.sites || [];
    const groups = rmmTenantCache.groups || [];
    fillSel('rmm-cli-org', orgs, 'id', o => o.name);
    fillSel('rmm-site-cli', clients, 'id', c => `${c.name} (SLA ${c.sla_target_pct}%)`);
    fillSel('rmm-grp-site', sites, 'id', s => s.name);
    fillSel('rmm-grp-pol', rmmPoliciesCache, 'id', p => `${p.name} (${p.execution_mode})`);
    fillSel('rmm-assign-group', groups, 'id', g => `${g.name}`);
    fillSel('rmm-rep-client', clients, 'id', c => c.name);

    const orgMap = Object.fromEntries(orgs.map(o => [o.id, o.name]));
    const cliMap = Object.fromEntries(clients.map(c => [c.id, c]));
    const siteMap = Object.fromEntries(sites.map(s => [s.id, s]));
    const polMap = Object.fromEntries(rmmPoliciesCache.map(p => [p.id, p.name]));

    const rows = groups.map(g => {
      const s = siteMap[g.site_id] || {};
      const c = cliMap[s.client_id] || {};
      const o = orgMap[c.org_id] || '-';
      return `<tr>
        <td>${esc(o)}</td><td>${esc(c.name || '-')}</td><td>${esc(s.name || '-')}</td>
        <td style="color:var(--text);font-weight:500;">${esc(g.name)}</td>
        <td class="mono" style="color:var(--text-3);">${esc(polMap[g.policy_id] || ('#' + g.policy_id))}</td>
      </tr>`;
    }).join('');
    $('rmm-tenant-tree').innerHTML = `<table class="data-table">
      <thead><tr><th>Organization</th><th>Client</th><th>Site</th><th>Group</th><th>Policy</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5" style="color:var(--text-3);">No groups configured.</td></tr>'}</tbody>
    </table>`;
  }

  function renderRmmPolicies() {
    $('rmm-policies-tbody').innerHTML = rmmPoliciesCache.map(p => `<tr>
      <td style="color:var(--text);font-weight:500;">${esc(p.name)}</td>
      <td class="mono">${esc(p.execution_mode)}</td>
      <td class="mono" style="font-size:11.5px;color:var(--text-3);">CPU ${p.cpu_warn_pct}/${p.cpu_crit_pct} · RAM ${p.ram_warn_pct}/${p.ram_crit_pct} · DSK ${p.disk_warn_pct}/${p.disk_crit_pct} · ${p.temp_warn_c}/${p.temp_crit_c}C</td>
      <td class="mono" style="font-size:12px;">${esc(p.patch_schedule || '-')}</td>
      <td>${p.id > 1 ? `<button class="btn btn-xs btn-danger" data-del-pol="${p.id}">Delete</button>` : ''}</td>
    </tr>`).join('') || '<tr><td colspan="5" style="color:var(--text-3);">No policies.</td></tr>';
  }

  $('rmm-ten-refresh').onclick = loadRmmTenantsView;
  $('rmm-org-create').onclick = async () => {
    const name = $('rmm-org-name').value.trim(); if (!name) return;
    const r = await api('/api/rmm/tenants/org', { method: 'POST', body: JSON.stringify({ name }) });
    if (r.ok && r.data.ok) { $('rmm-org-name').value = ''; toast('Organization created', 'ok'); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-cli-create').onclick = async () => {
    const name = $('rmm-cli-name').value.trim(); if (!name) return;
    const parseDecimal = (v, fb) => { const n = Number(String(v ?? '').replace(',', '.')); return Number.isFinite(n) ? n : fb; };
    const r = await api('/api/rmm/tenants/client', { method: 'POST', body: JSON.stringify({ org_id: Number($('rmm-cli-org').value) || 1, name, sla_target_pct: parseDecimal($('rmm-cli-sla').value, 99.5) }) });
    if (r.ok && r.data.ok) { $('rmm-cli-name').value = ''; toast('Client created', 'ok'); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-site-create').onclick = async () => {
    const name = $('rmm-site-name').value.trim(); if (!name) return;
    const r = await api('/api/rmm/tenants/site', { method: 'POST', body: JSON.stringify({ client_id: Number($('rmm-site-cli').value) || 1, name, location: $('rmm-site-loc').value.trim() }) });
    if (r.ok && r.data.ok) { $('rmm-site-name').value = ''; $('rmm-site-loc').value = ''; toast('Site created', 'ok'); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-grp-create').onclick = async () => {
    const name = $('rmm-grp-name').value.trim(); if (!name) return;
    const r = await api('/api/rmm/tenants/group', { method: 'POST', body: JSON.stringify({ site_id: Number($('rmm-grp-site').value) || 1, name, policy_id: Number($('rmm-grp-pol').value) || 1 }) });
    if (r.ok && r.data.ok) { $('rmm-grp-name').value = ''; toast('Device Group created', 'ok'); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-assign-btn').onclick = async () => {
    const node_id = $('rmm-assign-node').value;
    const gid = Number($('rmm-assign-group').value) || 1;
    const g = (rmmTenantCache.groups || []).find(x => x.id === gid);
    const s = g ? (rmmTenantCache.sites || []).find(x => x.id === g.site_id) : null;
    const c = s ? (rmmTenantCache.clients || []).find(x => x.id === s.client_id) : null;
    if (!node_id) return toast('Select a node first', 'warn');
    const r = await api('/api/rmm/tenants/assign', { method: 'POST', body: JSON.stringify({ node_id, org_id: c?.org_id || 1, client_id: c?.id || 1, site_id: s?.id || 1, group_id: gid }) });
    if (r.ok && r.data.ok) { toast('Node assigned to tenant group', 'ok'); fetchNodes(); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-pol-save').onclick = async () => {
    const name = $('rmm-pol-name').value.trim(); if (!name) return toast('Policy name required', 'warn');
    const body = {
      name,
      execution_mode: $('rmm-pol-mode').value,
      cpu_warn_pct: Number($('rmm-pol-cpu').value) || 80, cpu_crit_pct: Number($('rmm-pol-cpu-c').value) || 92,
      ram_warn_pct: Number($('rmm-pol-ram').value) || 80, ram_crit_pct: Number($('rmm-pol-ram-c').value) || 92,
      disk_warn_pct: Number($('rmm-pol-disk').value) || 80, disk_crit_pct: Number($('rmm-pol-disk-c').value) || 92,
      temp_warn_c: Number($('rmm-pol-temp').value) || 75, temp_crit_c: Number($('rmm-pol-temp-c').value) || 88,
      patch_schedule: $('rmm-pol-sched').value.trim() || 'Tue 03:00',
      patch_auto_critical: $('rmm-pol-autocrit').checked,
      patch_require_reboot_approval: $('rmm-pol-reboot-app').checked
    };
    const r = await api('/api/rmm/policies/save', { method: 'POST', body: JSON.stringify(body) });
    if (r.ok && r.data.ok) { $('rmm-pol-name').value = ''; toast('Policy saved', 'ok'); loadRmmTenantsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-policies-tbody').onclick = async (e) => {
    const b = e.target.closest('[data-del-pol]'); if (!b) return;
    const r = await api('/api/rmm/policies/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.delPol) }) });
    if (r.ok) { toast('Policy deleted', 'ok'); loadRmmTenantsView(); }
  };
  $('rmm-imp-run').onclick = async () => {
    const payload = $('rmm-imp-payload').value.trim(); if (!payload) return toast('Paste CSV or JSON export first', 'warn');
    const r = await api('/api/rmm/import', { method: 'POST', body: JSON.stringify({ source: $('rmm-imp-src').value, payload }) });
    if (r.ok && r.data.ok) {
      $('rmm-imp-result').textContent = `Imported ${r.data.imported} device(s) into multi-tenant hierarchy.`;
      toast(`Imported ${r.data.imported} devices`, 'ok');
      fetchNodes(); loadRmmTenantsView();
    } else {
      $('rmm-imp-result').textContent = r.data.error || 'Import failed';
      toast(r.data.error || 'Import failed', 'danger');
    }
  };

  async function loadRmmAlertsView() {
    const st = $('rmm-alert-filter').value || 'all';
    const [ar, pr, cr, er] = await Promise.all([
      api('/api/rmm/alerts?status=' + encodeURIComponent(st)),
      api('/api/rmm/predictive'),
      api('/api/rmm/channels'),
      api('/api/rmm/events')
    ]);
    if (pr.ok) {
      const list = pr.data.nodes || [];
      $('rmm-predictive-grid').innerHTML = list.length ? list.map(n => {
        const collecting = n.sufficient_data === false || n.health_score === null || n.health_score === undefined;
        const sc = collecting ? null : Number(n.health_score);
        const cls = collecting ? '' : (sc < 60 ? 'danger' : (sc < 80 ? 'warn' : ''));
        const eta = collecting ? 'Collecting baseline (>= 6 samples / 30 min)' : (n.days_until_disk_full >= 0 ? `${n.days_until_disk_full}d to disk full` : 'Disk trend stable');
        return `<div class="card">
          <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px;">
            <span style="font-weight:600;color:var(--text);">${esc(n.hostname || n.node_id)}</span>
            <span class="mono" style="font-size:11.5px;color:var(--text-3);">${n.samples || 0} samples</span>
          </div>
          <div class="rmm-score-big ${cls}">${collecting ? 'N/A' : sc}${collecting ? '<span style="font-size:12px;color:var(--text-3);margin-left:8px;">Collecting data</span>' : '<span style="font-size:13px;color:var(--text-3);"> / 100</span>'}</div>
          <div class="mono" style="font-size:11.5px;color:var(--text-3);margin-top:6px;">${esc(eta)}${collecting ? '' : ` · RAM slope ${(Number(n.ram_slope_pct_per_hour) || 0).toFixed(2)}%/h`}</div>
          <div style="font-size:12px;color:var(--text-2);margin-top:6px;">${(n.findings || []).length ? (n.findings || []).map(f => esc(f)).join(' · ') : 'No predictive anomalies detected.'}</div>
        </div>`;
      }).join('') : '<div class="card" style="color:var(--text-3);">No nodes registered for predictive analysis yet.</div>';
    }
    if (ar.ok) {
      const alerts = ar.data.alerts || [];
      $('rmm-alerts-tbody').innerHTML = alerts.length ? alerts.map(a => {
        const sevCls = a.severity === 'critical' ? 'danger' : (a.severity === 'warn' ? 'warn' : '');
        return `<tr>
          <td><span class="status-badge xs ${sevCls}">${esc(a.severity)}</span></td>
          <td class="mono">${esc(a.node_id || '-')}</td>
          <td><div style="color:var(--text);font-weight:500;">${esc(a.title)}</div><div style="font-size:12px;color:var(--text-3);">${esc(a.message || '')}</div></td>
          <td class="mono">${esc(a.status)}</td>
          <td class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(a.updated_at || a.created_at || '-')}</td>
          <td style="white-space:nowrap;">
            ${a.status === 'open' ? `<button class="btn btn-xs" data-al-ack="${a.id}">Ack</button> ` : ''}
            ${a.status !== 'resolved' ? `<button class="btn btn-xs" data-al-res="${a.id}">Resolve</button>` : ''}
          </td>
        </tr>`;
      }).join('') : '<tr><td colspan="6" style="color:var(--text-3);padding:14px;">No alerts match filter.</td></tr>';
      fetchRmmAlertBadge();
    }
    if (cr.ok) {
      const chs = cr.data.channels || [];
      $('rmm-channels-tbody').innerHTML = chs.length ? chs.map(c => `<tr>
        <td style="color:var(--text);">${esc(c.name)}</td><td class="mono">${esc(c.kind)}</td><td class="mono">${esc(c.min_severity)}</td>
        <td><button class="btn btn-xs" data-tog-ch="${c.id}" data-en="${c.enabled ? '0' : '1'}">${c.enabled ? 'Active' : 'Paused'}</button></td>
        <td><button class="btn btn-xs btn-danger" data-del-ch="${c.id}">Delete</button></td>
      </tr>`).join('') : '<tr><td colspan="5" style="color:var(--text-3);">No notification channels configured.</td></tr>';
    }
    if (er.ok) {
      const evs = er.data.events || [];
      $('rmm-events-tbody').innerHTML = evs.length ? evs.map(ev => `<tr>
        <td class="mono" style="font-size:11.5px;color:var(--text-4);">${esc(ev.created_at || '-')}</td>
        <td class="mono" style="color:${ev.severity === 'critical' ? 'var(--danger)' : ev.severity === 'warn' ? 'var(--warn)' : 'var(--text-3)'};">${esc(ev.severity)}</td>
        <td class="mono">${esc(ev.node_id || '-')}</td>
        <td>${esc(ev.title || ev.summary || ev.event_type)}</td>
      </tr>`).join('') : '<tr><td colspan="4" style="color:var(--text-3);">Event backbone stream is quiet.</td></tr>';
    }
  }
  $('rmm-alerts-refresh').onclick = loadRmmAlertsView;
  $('rmm-alert-filter').onchange = loadRmmAlertsView;
  $('rmm-alerts-tbody').onclick = async (e) => {
    const ack = e.target.closest('[data-al-ack]');
    const res = e.target.closest('[data-al-res]');
    if (!ack && !res) return;
    const id = Number(ack ? ack.dataset.alAck : res.dataset.alRes);
    const status = ack ? 'ack' : 'resolved';
    const r = await api('/api/rmm/alerts/status', { method: 'POST', body: JSON.stringify({ id, status }) });
    if (r.ok && r.data.ok) { toast(`Alert marked ${status}`, 'ok'); loadRmmAlertsView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  function syncChannelKindUi() {
    const isEmail = $('rmm-ch-kind').value === 'email';
    $('rmm-ch-smtp-fields').classList.toggle('hidden', !isEmail);
    $('rmm-ch-webhook-fields').classList.toggle('hidden', isEmail);
  }
  $('rmm-ch-kind').onchange = syncChannelKindUi;
  $('rmm-ch-smtp-tls').onchange = () => {
    const mode = $('rmm-ch-smtp-tls').value;
    const pEl = $('rmm-ch-smtp-port');
    if (mode === 'smtps' && (pEl.value === '587' || pEl.value === '25')) pEl.value = '465';
    else if (mode === 'starttls' && (pEl.value === '465' || pEl.value === '25')) pEl.value = '587';
    else if (mode === 'none' && (pEl.value === '587' || pEl.value === '465')) pEl.value = '25';
  };
  syncChannelKindUi();
  function buildChannelCfg() {
    const kind = $('rmm-ch-kind').value;
    if (kind === 'email') {
      return {
        smtp_host: $('rmm-ch-smtp-host').value.trim(),
        smtp_port: Number($('rmm-ch-smtp-port').value) || 587,
        tls_mode: $('rmm-ch-smtp-tls').value,
        smtp_user: $('rmm-ch-smtp-user').value.trim(),
        smtp_pass: $('rmm-ch-smtp-pass').value,
        from_email: $('rmm-ch-smtp-from').value.trim() || $('rmm-ch-smtp-user').value.trim(),
        to_email: $('rmm-ch-smtp-to').value.trim()
      };
    }
    const url = $('rmm-ch-url').value.trim();
    const chat = $('rmm-ch-chat').value.trim();
    return kind === 'telegram' ? { bot_token: url, chat_id: chat } : { webhook_url: url };
  }
  $('rmm-ch-test').onclick = async () => {
    const btn = $('rmm-ch-test');
    btn.disabled = true;
    try {
      const r = await api('/api/rmm/channels/test', { method: 'POST', body: JSON.stringify({ kind: $('rmm-ch-kind').value, config: buildChannelCfg() }) });
      toast(r.ok && r.data.ok ? (r.data.detail || 'Test notification delivered') : (r.data.detail || r.data.error || 'Delivery failed'), r.ok && r.data.ok ? 'ok' : 'danger');
    } finally {
      btn.disabled = false;
    }
  };
  $('rmm-ch-save').onclick = async () => {
    const name = $('rmm-ch-name').value.trim(); if (!name) return toast('Channel name required', 'warn');
    const r = await api('/api/rmm/channels/create', { method: 'POST', body: JSON.stringify({ name, kind: $('rmm-ch-kind').value, min_severity: $('rmm-ch-sev').value, config: buildChannelCfg() }) });
    if (r.ok && r.data.ok) {
      $('rmm-ch-name').value = ''; $('rmm-ch-url').value = ''; $('rmm-ch-smtp-pass').value = '';
      toast('Channel saved (secrets encrypted at rest)', 'ok');
      loadRmmAlertsView();
    } else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-channels-tbody').onclick = async (e) => {
    const tog = e.target.closest('[data-tog-ch]');
    if (tog) {
      await api('/api/rmm/channels/toggle', { method: 'POST', body: JSON.stringify({ id: Number(tog.dataset.togCh), enabled: tog.dataset.en === '1' }) });
      loadRmmAlertsView();
      return;
    }
    const b = e.target.closest('[data-del-ch]'); if (!b) return;
    await api('/api/rmm/channels/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.delCh) }) });
    loadRmmAlertsView();
  };

  function renderInlineOpsApproval(barEl, outEl, statusEl, actionId, label, nodeId, onDone) {
    if (!barEl || !actionId) return;
    barEl.classList.remove('hidden');
    barEl.innerHTML = `<div style="font-size:12.5px;color:var(--text);">
        <strong>Approval Required (Hybrid Policy):</strong> <span class="mono">${esc(label)}</span> on <span class="mono">${esc(nodeId)}</span>
      </div>
      <div style="display:flex;gap:6px;">
        <button class="btn btn-primary btn-xs" data-inline-app="${esc(actionId)}">Approve &amp; Execute</button>
        <button class="btn btn-danger btn-xs" data-inline-rej="${esc(actionId)}">Reject</button>
      </div>`;
    barEl.onclick = async (ev) => {
      const appBtn = ev.target.closest('[data-inline-app]');
      const rejBtn = ev.target.closest('[data-inline-rej]');
      if (!appBtn && !rejBtn) return;
      const aid = appBtn ? appBtn.dataset.inlineApp : rejBtn.dataset.inlineRej;
      barEl.querySelectorAll('button').forEach(b => { b.disabled = true; });
      if (statusEl) statusEl.textContent = appBtn ? 'Executing approved action...' : 'Rejecting...';
      const resp = await api('/api/approvals/decide', { method: 'POST', body: JSON.stringify({ action_id: aid, approve: !!appBtn }) });
      barEl.classList.add('hidden');
      barEl.innerHTML = '';
      if (appBtn) {
        const ar = resp.data?.executed_action || resp.data?.action_result || resp.data || {};
        const ok = !!(resp.ok && (ar.ok || resp.data?.ok));
        if (statusEl) statusEl.textContent = ok ? 'Completed' : 'Failed';
        if (outEl) outEl.textContent = ar.output || ar.summary || JSON.stringify(resp.data, null, 2);
        toast(ok ? `${label} approved & completed` : (ar.error || resp.data?.error || `${label} failed`), ok ? 'ok' : 'danger');
        if (onDone) onDone(ok, ar);
      } else {
        if (statusEl) statusEl.textContent = 'Rejected';
        if (outEl) outEl.textContent = 'Action rejected by operator.';
        toast(`${label} rejected`, 'warn');
      }
      fetchApprovals().catch(() => {});
    };
  }
  async function runRmmCachedAction(action, params = {}, label = action) {
    const node_id = $('rmm-ops-node').value;
    if (!node_id) return toast('Select a target node first', 'warn');
    const appBar = $('rmm-ops-approval-bar');
    if (appBar) { appBar.classList.add('hidden'); appBar.innerHTML = ''; }
    $('rmm-ops-output-title').textContent = `${label} · ${node_id}`;
    $('rmm-ops-status').textContent = 'Running...';
    $('rmm-ops-output').textContent = 'Executing action on node over mTLS...';
    const r = await api('/api/rmm/action-cache', { method: 'POST', body: JSON.stringify({ node_id, action, params }) });
    if (r.status === 202 || r.data?.requires_approval || r.data?.status === 'awaiting_approval') {
      $('rmm-ops-status').textContent = 'Awaiting Approval';
      $('rmm-ops-output').textContent = r.data.summary || JSON.stringify(r.data, null, 2);
      toast(`${label} requires operator approval`, 'warn');
      const aid = r.data?.action_id || r.data?.pending_action?.action_id || '';
      renderInlineOpsApproval(appBar, $('rmm-ops-output'), $('rmm-ops-status'), aid, label, node_id, (ok) => {
        if (ok) {
          if (action === 'patch.reboot_schedule') {
            if (params.cancel || params.mode === 'cancel') clearPowerForNode(node_id);
            else recordLocalPendingPower(node_id, 'restart', Number(params.delay_sec) || 300, 'patches', 'operator');
            fetchPendingPower().catch(() => {});
          }
          loadRmmSnapshots();
        }
      });
      fetchApprovals().catch(() => {});
      return;
    }
    $('rmm-ops-status').textContent = (r.ok && r.data.ok) ? 'Completed' : 'Failed';
    $('rmm-ops-output').textContent = r.data.output || r.data.summary || JSON.stringify(r.data, null, 2);
    if (r.ok && r.data.ok) {
      toast(r.data.summary || `${label} completed`, 'ok');
      if (action === 'patch.reboot_schedule') {
        if (params.cancel || params.mode === 'cancel') clearPowerForNode(node_id);
        else recordLocalPendingPower(node_id, 'restart', Number(params.delay_sec) || 300, 'patches', 'operator');
        fetchPendingPower().catch(() => {});
      }
      loadRmmSnapshots();
    } else toast(r.data.error || r.data.summary || `${label} failed`, 'danger');
  }
  async function loadRmmSnapshots() {
    const kind = $('rmm-snap-kind').value;
    const r = await api('/api/rmm/snapshots?kind=' + encodeURIComponent(kind));
    if (!r.ok) return;
    const raw = r.data.snapshots;
    const list = Array.isArray(raw)
      ? raw
      : (raw && typeof raw === 'object' ? Object.entries(raw).map(([node_id, payload]) => ({ node_id, collected_at: payload?.updated_at || '-', payload })) : []);
    $('rmm-snaps-tbody').innerHTML = list.length ? list.map(s => `<tr>
      <td class="mono" style="color:var(--text);">${esc(s.node_id)}</td>
      <td class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(s.collected_at || s.updated_at || '-')}</td>
      <td class="mono" style="font-size:12px;color:var(--text-2);max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(JSON.stringify(s.payload || {}).slice(0, 180))}</td>
    </tr>`).join('') : '<tr><td colspan="3" style="color:var(--text-3);padding:12px;">No cached snapshots for this category yet.</td></tr>';
  }
  $('rmm-act-patch-scan').onclick = () => runRmmCachedAction('patch.scan', {}, 'Patch Scan');
  $('rmm-act-patch-install').onclick = () => runRmmCachedAction('patch.install', { critical_only: true }, 'Install Critical Patches');
  $('rmm-act-inv-sw').onclick = () => runRmmCachedAction('inventory.software', {}, 'Software Inventory');
  $('rmm-act-inv-hw').onclick = () => runRmmCachedAction('inventory.hardware', {}, 'Hardware & SMART Inventory');
  $('rmm-act-av').onclick = () => runRmmCachedAction('security.av_status', {}, 'AV / EDR Security Posture');
  $('rmm-act-backup').onclick = () => runRmmCachedAction('backup.status', {}, 'Backup & BitLocker Posture');
  $('rmm-act-evlogs').onclick = () => runRmmCachedAction('monitoring.event_logs', { limit: 25 }, 'OS Event Logs');
  $('rmm-pkg-install').onclick = () => {
    const pkg = $('rmm-pkg-id').value.trim(); if (!pkg) return toast('Enter package ID', 'warn');
    runRmmCachedAction('software.install', { package: pkg, manager: $('rmm-pkg-mgr').value }, `Install ${pkg}`);
  };
  $('rmm-pkg-upgrade').onclick = () => {
    const pkg = $('rmm-pkg-id').value.trim(); if (!pkg) return toast('Enter package ID', 'warn');
    runRmmCachedAction('software.upgrade', { package: pkg, manager: $('rmm-pkg-mgr').value }, `Upgrade ${pkg}`);
  };
  $('rmm-pkg-uninstall').onclick = () => {
    const pkg = $('rmm-pkg-id').value.trim(); if (!pkg) return toast('Enter package ID', 'warn');
    runRmmCachedAction('software.uninstall', { package: pkg, manager: $('rmm-pkg-mgr').value }, `Uninstall ${pkg}`);
  };
  $('rmm-svc-run').onclick = () => {
    const service = $('rmm-svc-name').value.trim(); if (!service) return toast('Enter service name', 'warn');
    runRmmCachedAction('monitoring.service_control', { service, operation: $('rmm-svc-op').value }, `Service ${service}`);
  };
  $('rmm-reboot-sched').onclick = () => runRmmCachedAction('patch.reboot_schedule', { mode: 'schedule', delay_sec: Number($('rmm-reboot-delay').value) || 300, cancel: false }, 'Schedule Reboot');
  $('rmm-reboot-cancel').onclick = () => runRmmCachedAction('patch.reboot_schedule', { mode: 'cancel', cancel: true }, 'Cancel Reboot');
  $('rmm-snap-kind').onchange = loadRmmSnapshots;
  $('rmm-snap-refresh').onclick = loadRmmSnapshots;

  $('rmm-auto-tabs').onclick = (e) => {
    const b = e.target.closest('[data-auto-tab]'); if (!b) return;
    applyRmmAutoTabUi(b.dataset.autoTab);
    scheduleSaveUiState();
    loadRmmAutoView();
  };
  async function loadRmmAutoView() {
    const [sr, jr, tr, nr] = await Promise.all([api('/api/rmm/scripts'), api('/api/rmm/jobs'), api('/api/rmm/tickets'), api('/api/rmm/network-devices')]);
    if (sr.ok) {
      $('rmm-scripts-tbody').innerHTML = (sr.data.scripts || []).map(s => `<tr>
        <td style="color:var(--text);font-weight:500;">${esc(s.name)}</td>
        <td class="mono">${esc(s.language)}</td>
        <td><span class="rmm-risk-pill ${esc(s.risk)}">${esc(s.risk)}</span></td>
        <td style="white-space:nowrap;">
          <button class="btn btn-xs btn-primary" data-run-sc="${s.id}">Run</button>
          <button class="btn btn-xs btn-danger" data-del-sc="${s.id}">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-3);">No scripts.</td></tr>';
    }
    if (jr.ok) {
      $('rmm-jobs-tbody').innerHTML = (jr.data.jobs || []).map(j => `<tr>
        <td style="color:var(--text);">${esc(j.name)}</td>
        <td class="mono">${esc(j.action || ('script #' + j.script_id))}</td>
        <td class="mono">${j.interval_minutes}m</td>
        <td><button class="btn btn-xs" data-tog-job="${j.id}" data-en="${j.enabled ? '0' : '1'}">${j.enabled ? 'Active' : 'Paused'}</button></td>
        <td><button class="btn btn-xs btn-danger" data-del-job="${j.id}">Del</button></td>
      </tr>`).join('') || '<tr><td colspan="5" style="color:var(--text-3);">No scheduled jobs.</td></tr>';
      $('rmm-jobruns-tbody').innerHTML = (jr.data.runs || []).map(rn => `<tr>
        <td class="mono">#${rn.job_id}</td><td class="mono">${esc(rn.node_id)}</td>
        <td>${rn.ok ? '<span style="color:var(--text-2);">OK</span>' : '<span class="status-badge xs danger">FAIL</span>'}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-3);">${esc((rn.output || '').slice(0, 90))}</td>
      </tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-3);">No job executions yet.</td></tr>';
    }
    if (tr.ok) {
      $('rmm-tickets-tbody').innerHTML = (tr.data.tickets || []).map(t => `<tr>
        <td class="mono">#${t.id}</td>
        <td><span class="status-badge xs ${t.priority === 'critical' ? 'danger' : (t.priority === 'high' ? 'warn' : '')}">${esc(t.priority)}</span></td>
        <td><div style="color:var(--text);">${esc(t.title)}</div><div style="font-size:11.5px;color:var(--text-3);">${esc(t.description || '')}</div></td>
        <td class="mono">${esc(t.node_id || '-')}</td>
        <td class="mono">${esc(t.status)}</td>
        <td style="white-space:nowrap;">
          ${t.status !== 'in_progress' ? `<button class="btn btn-xs" data-tk-st="${t.id}" data-st="in_progress">Start</button> ` : ''}
          ${t.status !== 'resolved' ? `<button class="btn btn-xs" data-tk-st="${t.id}" data-st="resolved">Resolve</button>` : ''}
        </td>
      </tr>`).join('') || '<tr><td colspan="6" style="color:var(--text-3);">No tickets open.</td></tr>';
      $('rmm-psa-tbody').innerHTML = (tr.data.integrations || []).map(i => `<tr>
        <td class="mono" style="color:var(--text);">${esc(i.provider)}</td>
        <td class="mono" style="font-size:11.5px;">${esc(i.base_url)}</td>
        <td class="mono">${esc(i.project_key)}</td>
        <td><button class="btn btn-xs btn-danger" data-del-psa="${i.id}">Del</button></td>
      </tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-3);">No external PSA connected.</td></tr>';
    }
    if (nr.ok) {
      $('rmm-netdev-tbody').innerHTML = (nr.data.devices || []).map(d => `<tr>
        <td class="mono" style="color:var(--text);">${esc(d.ip)}</td>
        <td class="mono">${esc(d.mac || '-')}</td>
        <td>${esc(d.hostname || '-')}</td>
        <td class="mono" style="color:var(--text-3);">${esc(d.discovered_by_node || '-')}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-2);">${esc(d.snmp_sysdescr || d.open_ports_json || '-')}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-4);">${esc(d.last_seen || '-')}</td>
      </tr>`).join('') || '<tr><td colspan="6" style="color:var(--text-3);">Run LAN Discovery or SNMP GET to populate devices.</td></tr>';
    }
  }
  $('rmm-sc-save').onclick = async () => {
    const name = $('rmm-sc-name').value.trim(), content = $('rmm-sc-content').value.trim();
    if (!name || !content) return toast('Script name and content required', 'warn');
    const r = await api('/api/rmm/scripts/create', { method: 'POST', body: JSON.stringify({ name, language: $('rmm-sc-lang').value, risk: $('rmm-sc-risk').value, content }) });
    if (r.ok && r.data.ok) { $('rmm-sc-name').value = ''; $('rmm-sc-content').value = ''; toast('Script saved', 'ok'); loadRmmAutoView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-scripts-tbody').onclick = async (e) => {
    const runB = e.target.closest('[data-run-sc]');
    if (runB) {
      const node_id = $('rmm-sc-run-node').value; if (!node_id) return toast('Select run target node', 'warn');
      const appBar = $('rmm-script-approval-bar');
      if (appBar) { appBar.classList.add('hidden'); appBar.innerHTML = ''; }
      $('rmm-script-out').classList.remove('hidden');
      $('rmm-script-out').textContent = 'Running script...';
      const r = await api('/api/rmm/scripts/run', { method: 'POST', body: JSON.stringify({ script_id: Number(runB.dataset.runSc), node_id }) });
      if (r.status === 202 || r.data?.requires_approval || r.data?.status === 'awaiting_approval') {
        $('rmm-script-out').textContent = r.data.summary || JSON.stringify(r.data, null, 2);
        toast('Script requires operator approval (Hybrid policy)', 'warn');
        const aid = r.data?.action_id || r.data?.pending_action?.action_id || '';
        renderInlineOpsApproval(appBar, $('rmm-script-out'), null, aid, `Script #${runB.dataset.runSc}`, node_id);
        fetchApprovals().catch(() => {});
        return;
      }
      $('rmm-script-out').textContent = r.data.output || r.data.summary || JSON.stringify(r.data, null, 2);
      toast(r.ok && r.data.ok ? 'Script finished' : (r.data.error || 'Script failed'), r.ok && r.data.ok ? 'ok' : 'danger');
      return;
    }
    const delB = e.target.closest('[data-del-sc]');
    if (delB) { await api('/api/rmm/scripts/delete', { method: 'POST', body: JSON.stringify({ id: Number(delB.dataset.delSc) }) }); loadRmmAutoView(); }
  };
  $('rmm-job-create').onclick = async () => {
    const name = $('rmm-job-name').value.trim(); if (!name) return toast('Job name required', 'warn');
    const r = await api('/api/rmm/jobs/create', { method: 'POST', body: JSON.stringify({ name, action: $('rmm-job-action').value, target_type: 'all', interval_minutes: Number($('rmm-job-interval').value) || 360, enabled: true }) });
    if (r.ok && r.data.ok) { $('rmm-job-name').value = ''; toast('Job scheduled', 'ok'); loadRmmAutoView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-jobs-tbody').onclick = async (e) => {
    const tog = e.target.closest('[data-tog-job]');
    if (tog) { await api('/api/rmm/jobs/toggle', { method: 'POST', body: JSON.stringify({ id: Number(tog.dataset.togJob), enabled: tog.dataset.en === '1' }) }); loadRmmAutoView(); return; }
    const del = e.target.closest('[data-del-job]');
    if (del) { await api('/api/rmm/jobs/delete', { method: 'POST', body: JSON.stringify({ id: Number(del.dataset.delJob) }) }); loadRmmAutoView(); }
  };
  $('rmm-tk-create').onclick = async () => {
    const title = $('rmm-tk-title').value.trim(); if (!title) return toast('Title required', 'warn');
    const r = await api('/api/rmm/tickets/create', { method: 'POST', body: JSON.stringify({ title, description: $('rmm-tk-desc').value.trim(), node_id: $('rmm-tk-node').value, priority: $('rmm-tk-prio').value }) });
    if (r.ok && r.data.ok) { $('rmm-tk-title').value = ''; $('rmm-tk-desc').value = ''; toast('Ticket opened', 'ok'); loadRmmAutoView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-tickets-tbody').onclick = async (e) => {
    const b = e.target.closest('[data-tk-st]'); if (!b) return;
    await api('/api/rmm/tickets/status', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.tkSt), status: b.dataset.st }) });
    loadRmmAutoView();
  };
  $('rmm-psa-save').onclick = async () => {
    const base_url = $('rmm-psa-url').value.trim(); if (!base_url) return toast('Base URL required', 'warn');
    const r = await api('/api/rmm/psa/save', { method: 'POST', body: JSON.stringify({ provider: $('rmm-psa-prov').value, base_url, project_key: $('rmm-psa-proj').value.trim(), api_token: $('rmm-psa-token').value.trim() }) });
    if (r.ok && r.data.ok) { $('rmm-psa-token').value = ''; toast('PSA connector saved', 'ok'); loadRmmAutoView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-psa-tbody').onclick = async (e) => {
    const b = e.target.closest('[data-del-psa]'); if (!b) return;
    await api('/api/rmm/psa/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.delPsa) }) });
    loadRmmAutoView();
  };
  $('rmm-net-scan').onclick = async () => {
    const node_id = $('rmm-net-node').value; if (!node_id) return toast('Select scanner node', 'warn');
    $('rmm-snmp-out').classList.remove('hidden'); $('rmm-snmp-out').textContent = 'Scanning LAN...';
    const r = await api('/api/rmm/action-cache', { method: 'POST', body: JSON.stringify({ node_id, action: 'network.discover', params: {} }) });
    $('rmm-snmp-out').textContent = r.data.output || r.data.summary || JSON.stringify(r.data, null, 2);
    toast(r.ok && r.data.ok ? (r.data.summary || 'LAN scan completed') : (r.data.error || 'LAN scan failed'), r.ok && r.data.ok ? 'ok' : 'danger');
    loadRmmAutoView();
  };
  $('rmm-snmp-run').onclick = async () => {
    const node_id = $('rmm-net-node').value, host = $('rmm-snmp-host').value.trim();
    if (!node_id || !host) return toast('Select scanner node and target IP', 'warn');
    $('rmm-snmp-out').classList.remove('hidden'); $('rmm-snmp-out').textContent = 'Sending SNMP v2c GET...';
    const r = await api('/api/rmm/action-cache', { method: 'POST', body: JSON.stringify({ node_id, action: 'network.snmp_get', params: { host, community: $('rmm-snmp-comm').value.trim() || 'public', oid: $('rmm-snmp-oid').value.trim() || '1.3.6.1.2.1.1.1.0' } }) });
    $('rmm-snmp-out').textContent = r.data.output || r.data.summary || JSON.stringify(r.data, null, 2);
    toast(r.ok && r.data.ok ? (r.data.summary || 'SNMP query succeeded') : (r.data.error || 'SNMP query failed'), r.ok && r.data.ok ? 'ok' : 'danger');
    loadRmmAutoView();
  };

  $('rmm-comp-tabs').onclick = (e) => {
    const b = e.target.closest('[data-comp-tab]'); if (!b) return;
    applyRmmCompTabUi(b.dataset.compTab);
    scheduleSaveUiState();
    loadRmmComplianceView();
  };
  async function loadRmmComplianceView() {
    const [tr, ur, kr, ar, rr, pr, tlr] = await Promise.all([
      api('/api/rmm/tenants'), api('/api/rmm/users'), api('/api/rmm/apikeys'),
      api('/api/rmm/audit?limit=100'), api('/api/rmm/releases'), api('/api/rmm/plugins'), api('/api/rmm/tools')
    ]);
    if (tr.ok) { rmmTenantCache = tr.data; fillSel('rmm-rep-client', tr.data.clients || [], 'id', c => c.name); }
    if (ur.ok) {
      $('rmm-users-tbody').innerHTML = (ur.data.users || []).map(u => `<tr>
        <td class="mono" style="color:var(--text);">${esc(u.username)}</td><td class="mono">${esc(u.role)}</td>
        <td class="mono">${u.client_scope_id || 'All'}</td><td class="mono" style="font-size:11.5px;color:var(--text-4);">${esc(u.created_at || '-')}</td>
        <td><button class="btn btn-xs btn-danger" data-del-usr="${u.id}">Delete</button></td>
      </tr>`).join('') || '<tr><td colspan="5" style="color:var(--text-3);">No additional RBAC accounts created.</td></tr>';
    }
    if (kr.ok) {
      $('rmm-keys-tbody').innerHTML = (kr.data.api_keys || []).map(k => `<tr>
        <td style="color:var(--text);">${esc(k.name)}</td><td class="mono">${esc(k.key_prefix)}</td><td class="mono">${esc(k.role)}</td>
        <td class="mono">${k.revoked ? '<span style="color:var(--danger);">Revoked</span>' : 'Active'}</td>
        <td>${!k.revoked ? `<button class="btn btn-xs btn-danger" data-rev-key="${k.id}">Revoke</button>` : ''}</td>
      </tr>`).join('') || '<tr><td colspan="5" style="color:var(--text-3);">No API keys issued.</td></tr>';
    }
    if (ar.ok) {
      $('rmm-audit-chain-tbody').innerHTML = (ar.data.entries || []).map(a => `<tr>
        <td class="mono">#${a.id}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-4);">${esc(a.created_at)}</td>
        <td class="mono">${esc(a.actor)} (${esc(a.actor_role)})</td>
        <td class="mono" style="color:var(--text);">${esc(a.action)}</td>
        <td class="mono">${esc(a.target_node || '-')}</td>
        <td class="mono">${esc(a.status)}</td>
        <td class="mono" style="font-size:11px;color:var(--text-3);">${esc((a.entry_hash || '').slice(0, 18))}...</td>
      </tr>`).join('') || '<tr><td colspan="7" style="color:var(--text-3);">No immutable audit chain records yet.</td></tr>';
    }
    if (rr.ok) {
      $('rmm-releases-tbody').innerHTML = (rr.data.releases || []).map(x => `<tr>
        <td class="mono" style="color:var(--text);">${esc(x.version)}</td><td class="mono">${esc(x.platform)}</td>
        <td class="mono" style="font-size:11px;color:var(--text-3);">${esc((x.sha256 || '').slice(0, 24))}...</td>
      </tr>`).join('') || '<tr><td colspan="3" style="color:var(--text-3);">No signed agent releases registered.</td></tr>';
    }
    if (pr.ok) {
      $('rmm-plugins-tbody').innerHTML = (pr.data.plugins || []).map(p => `<tr>
        <td style="color:var(--text);">${esc(p.name)}</td><td class="mono">${esc(p.action)}</td>
        <td><span class="rmm-risk-pill ${esc(p.risk)}">${esc(p.risk)}</span></td>
        <td style="white-space:nowrap;">
          <button class="btn btn-xs btn-primary" data-run-plg="${p.id}">Run</button>
          <button class="btn btn-xs btn-danger" data-del-plg="${p.id}">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-3);">No custom tool plugins registered.</td></tr>';
    }
    if (tlr.ok) {
      const tls = tlr.data.tools || [];
      $('rmm-tools-count').textContent = `${tls.length} registered tools`;
      $('rmm-tools-tbody').innerHTML = tls.map(t => `<tr>
        <td class="mono" style="color:var(--text);">${esc(t.action)}</td><td class="mono" style="color:var(--text-3);">${esc(t.category)}</td>
        <td><span class="rmm-risk-pill ${esc(t.risk)}">${esc(t.risk)}</span></td>
        <td class="mono">${esc(t.min_role)}</td><td class="mono">${t.timeout_sec}s</td>
        <td style="color:var(--text-2);">${esc(t.summary)}</td>
      </tr>`).join('');
    }
  }
  $('rmm-comp-run').onclick = async () => {
    const node_id = $('rmm-comp-node').value; if (!node_id) return toast('Select a target node', 'warn');
    const r = await api('/api/rmm/action-cache', { method: 'POST', body: JSON.stringify({ node_id, action: 'compliance.audit', params: {} }) });
    if (!r.ok || !r.data.ok) return toast(r.data.error || 'Compliance audit failed', 'danger');
    const fw = (r.data.data && r.data.data.frameworks) || {};
    const list = Object.values(fw);
    $('rmm-comp-scores').innerHTML = list.map(f => {
      const cls = f.score < 60 ? 'danger' : (f.score < 85 ? 'warn' : '');
      return `<div class="kv-flat"><div class="overline">${esc(f.framework)}</div><div class="rmm-score-big ${cls}" style="margin-top:4px;">${f.score}%</div><div class="mono" style="font-size:11.5px;color:var(--text-3);">${f.passed}/${f.total} controls passed</div></div>`;
    }).join('');
    const ctrls = list.flatMap(f => (f.controls || []).map(c => ({ fw: f.framework, ...c })));
    $('rmm-comp-controls').innerHTML = `<table class="data-table"><thead><tr><th>Framework</th><th>Control</th><th>Status</th><th>Detail</th></tr></thead><tbody>${ctrls.map(c => `<tr>
      <td class="mono">${esc(c.fw)}</td><td class="mono" style="color:var(--text);">${esc(c.id)}</td>
      <td>${c.passed ? '<span style="color:var(--text-2);">PASS</span>' : '<span class="status-badge xs danger">FAIL</span>'}</td>
      <td style="color:var(--text-3);">${esc(c.title || c.detail || '')}</td>
    </tr>`).join('')}</tbody></table>`;
    toast('Compliance audit completed', 'ok');
  };
  $('rmm-rep-load').onclick = async () => {
    const cid = $('rmm-rep-client').value || '1';
    const r = await api('/api/rmm/reports/client?client_id=' + encodeURIComponent(cid));
    if (!r.ok) return toast(r.data.error || 'Failed', 'danger');
    const d = r.data;
    $('rmm-rep-box').innerHTML = [
      ['Client', d.client_name || ('#' + cid)],
      ['SLA Target', `${d.sla_target_pct ?? 99.5}%`],
      ['Fleet Availability', `${d.availability_pct ?? 100}% (${d.online_nodes || 0}/${d.total_nodes || 0} online)`],
      ['Open Alerts', String(d.open_alerts ?? 0)],
      ['Open Tickets', String(d.open_tickets ?? 0)],
      ['Resolved Tickets', String(d.resolved_tickets ?? 0)],
      ['Audit Chain Status', d.audit_chain?.valid ? `Verified (${d.audit_chain.total_entries} links)` : 'Integrity Issue']
    ].map(([k, v]) => `<div class="info-kv"><span>${esc(k)}</span><span class="mono">${esc(v)}</span></div>`).join('');
  };
  $('rmm-usr-create').onclick = async () => {
    const r = await api('/api/rmm/users/create', { method: 'POST', body: JSON.stringify({ username: $('rmm-usr-name').value.trim(), role: $('rmm-usr-role').value, password: $('rmm-usr-pw').value }) });
    if (r.ok && r.data.ok) { $('rmm-usr-name').value = ''; $('rmm-usr-pw').value = ''; toast('RBAC user created', 'ok'); loadRmmComplianceView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-users-tbody').onclick = async (e) => {
    const b = e.target.closest('[data-del-usr]'); if (!b) return;
    await api('/api/rmm/users/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.delUsr) }) });
    loadRmmComplianceView();
  };
  $('rmm-key-create').onclick = async () => {
    const r = await api('/api/rmm/apikeys/create', { method: 'POST', body: JSON.stringify({ name: $('rmm-key-name').value.trim(), role: $('rmm-key-role').value }) });
    if (r.ok && r.data.ok) {
      $('rmm-key-name').value = '';
      $('rmm-key-reveal').classList.remove('hidden');
      $('rmm-key-reveal').textContent = `Copy API Key now (shown once):\nX-MASS-API-Key: ${r.data.api_key}`;
      toast('Scoped API key issued', 'ok');
      loadRmmComplianceView();
    } else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-keys-tbody').onclick = async (e) => {
    const b = e.target.closest('[data-rev-key]'); if (!b) return;
    await api('/api/rmm/apikeys/revoke', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.revKey) }) });
    loadRmmComplianceView();
  };
  $('rmm-audit-verify-btn').onclick = async () => {
    const r = await api('/api/rmm/audit/verify');
    if (r.ok) {
      const v = r.data;
      $('rmm-audit-verify-msg').textContent = v.valid
        ? `VERIFIED: ${v.total_entries} immutable audit link(s) intact (head ${String(v.head_hash || '').slice(0, 16)}...)`
        : `TAMPER DETECTED at entry #${v.broken_at_id}: ${v.error || 'hash mismatch'}`;
      $('rmm-audit-verify-msg').style.color = v.valid ? 'var(--text)' : 'var(--danger)';
    }
  };
  $('rmm-rel-save').onclick = async () => {
    const r = await api('/api/rmm/releases/register', { method: 'POST', body: JSON.stringify({
      version: $('rmm-rel-ver').value.trim(), platform: $('rmm-rel-plat').value.trim(),
      download_url: $('rmm-rel-url').value.trim(), sha256: $('rmm-rel-sha').value.trim(),
      ed25519_sig_b64: $('rmm-rel-sig').value.trim()
    }) });
    if (r.ok && r.data.ok) { toast('Signed agent release registered', 'ok'); loadRmmComplianceView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-plg-save').onclick = async () => {
    const r = await api('/api/rmm/plugins/create', { method: 'POST', body: JSON.stringify({
      name: $('rmm-plg-name').value.trim(), action: $('rmm-plg-act').value.trim(),
      risk: $('rmm-plg-risk').value, command_template: $('rmm-plg-cmd').value.trim()
    }) });
    if (r.ok && r.data.ok) { $('rmm-plg-name').value = ''; $('rmm-plg-act').value = ''; $('rmm-plg-cmd').value = ''; toast('Plugin registered', 'ok'); loadRmmComplianceView(); }
    else toast(r.data.error || 'Failed', 'danger');
  };
  $('rmm-plugins-tbody').onclick = async (e) => {
    const runB = e.target.closest('[data-run-plg]');
    if (runB) {
      const node_id = $('rmm-comp-node').value || $('rmm-ops-node').value || state.nodes[0]?.node_id || '';
      if (!node_id) return toast('Select a target node first', 'warn');
      const r = await api('/api/rmm/plugins/run', { method: 'POST', body: JSON.stringify({ plugin_id: Number(runB.dataset.runPlg), node_id }) });
      if (r.status === 202 || r.data?.requires_approval) {
        toast('Plugin queued for approval in Approvals tab', 'warn');
        fetchApprovals().catch(() => {});
        return;
      }
      toast(r.ok && r.data.ok ? (r.data.summary || 'Plugin executed') : (r.data.error || 'Plugin failed'), r.ok && r.data.ok ? 'ok' : 'danger');
      return;
    }
    const b = e.target.closest('[data-del-plg]'); if (!b) return;
    await api('/api/rmm/plugins/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.delPlg) }) });
    loadRmmComplianceView();
  };


  async function doSetupPassword() {
    const pw = $('setup-pw-input').value;
    const pw2 = $('setup-pw2-input').value;
    const code = $('setup-code-input').value.trim();
    $('setup-error').textContent = '';
    if (pw.length < 12) { $('setup-error').textContent = 'Password must be at least 12 characters (letters + digits).'; return; }
    if (pw !== pw2) { $('setup-error').textContent = 'Passwords do not match.'; return; }
    $('setup-btn').disabled = true;
    try {
      const r = await api('/api/auth/setup', { method: 'POST', body: JSON.stringify({ password: pw, setup_code: code }) });
      if (r.ok && r.data.ok) {
        state.csrf = r.data.csrf_token || '';
        state.passwordConfigured = true;
        $('setup-pw-input').value = ''; $('setup-pw2-input').value = ''; $('setup-code-input').value = '';
        await bootstrapApp();
        toast('Master password configured', 'ok');
      } else {
        $('setup-error').textContent = r.data.error || `Setup failed (HTTP ${r.status})`;
      }
    } catch (e) { $('setup-error').textContent = e.message; }
    finally { $('setup-btn').disabled = false; }
  }

  async function doLogin() {
    const username = ($('login-username')?.value || '').trim();
    const cred = $('token-input').value.trim();
    $('login-error').textContent = '';
    if (!cred) { $('login-error').textContent = 'Password or access token is required.'; return; }
    $('login-btn').disabled = true;
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ username, password: cred }) });
      if (r.ok && r.data.ok) {
        state.csrf = r.data.csrf_token || '';
        updateOperatorBadge(r.data.username, r.data.role);
        $('token-input').value = '';
        await bootstrapApp();
      } else {
        $('login-error').textContent = r.data.error || `Authentication failed (HTTP ${r.status})`;
      }
    } catch (e) { $('login-error').textContent = e.message; }
    finally { $('login-btn').disabled = false; }
  }

  $('setup-btn').onclick = doSetupPassword;
  $('setup-pw2-input').onkeydown = (e) => { if (e.key === 'Enter') doSetupPassword(); };
  $('login-btn').onclick = doLogin;
  $('token-input').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  $('switch-to-token-btn').onclick = () => showLogin(false);
  $('switch-to-setup-btn').onclick = () => showLogin(true);
  $('logout-btn').onclick = async () => { await api('/api/auth/logout', { method: 'POST', body: '{}' }).catch(() => {}); state.csrf = ''; try { localStorage.removeItem(UI_STATE_KEY); } catch (_) {} showLogin(); };
  $('global-sync-btn').onclick = () => syncAll(true);

  async function bootstrapApp() {
    const savedUi = restoreUiStateBeforeSync();
    bindUiPersistenceListeners();
    showApp();
    loadMeshThreads();
    renderConsoleTabs();
    renderConsoleOutput(true);
    renderMeshChat(true);
    switchView(state.activeView || 'dashboard', { deferFetch: true });

    await syncAll(true);

    const v = state.activeView;
    if (v === 'desktop') {
      await refreshDesktopMonitors();
      if (savedUi?.desktop?.wasConnected && state.desktop.nodeId) startDesktopStream();
    } else if (v === 'files') {
      if (state.files.nodeId) await browseFiles(state.files.path || '');
      if (savedUi?.editorDraft?.open && savedUi.editorDraft.path && (!savedUi.editorDraft.nodeId || savedUi.editorDraft.nodeId === state.files.nodeId)) {
        state.files.editingPath = savedUi.editorDraft.path;
        $('editor-path').textContent = `${state.files.nodeId} :: ${savedUi.editorDraft.path}`;
        $('editor-meta').textContent = savedUi.editorDraft.meta || 'Restored unsaved draft';
        $('editor-content').value = savedUi.editorDraft.content || '';
        $('editor-backdrop').classList.add('open');
      }
      if (savedUi?.transfersOpen) openTransfersModal();
    } else if (v === 'system') {
      await refreshSystemView();
    } else if (v === 'mesh') {
      renderMeshChat(true);
      if (savedUi?.memDraft?.open && savedUi.memDraft.sessionId === state.mesh.activeThreadId) {
        openSessionMemoryModal(savedUi.memDraft.content);
      }
    } else if (v === 'rmm-tenants') {
      await loadRmmTenantsView();
    } else if (v === 'rmm-alerts') {
      await loadRmmAlertsView();
    } else if (v === 'rmm-patches') {
      await Promise.all([loadPatchMatrix(), loadRmmSnapshots()]);
    } else if (v === 'rmm-backups') {
      await loadBackupsView();
    } else if (v === 'rmm-tickets') {
      await loadTicketsView();
    } else if (v === 'rmm-auto') {
      await loadRmmAutoView();
    } else if (v === 'rmm-compliance') {
      await loadRmmComplianceView();
    }

    restoreScrollPos($('view-' + v), 'view-' + v);
    if (v === 'mesh' && state.mesh.activeThreadId) restoreScrollPos($('mesh-chat-feed'), 'mesh-chat:' + state.mesh.activeThreadId);
    if (v === 'console' && state.activeConsoleTabId) restoreScrollPos($('con-output'), 'con-out:' + state.activeConsoleTabId);

    uiStateRestoring = false;
    uiStateReady = true;
    requestAnimationFrame(repositionAllThumbs);
    scheduleSaveUiState();
  }

  setInterval(() => {
    if (!$('app-shell').classList.contains('hidden') && $('auto-sync-toggle').checked) {
      fetchNodes().catch(() => {});
      fetchApprovals().catch(() => {});
      fetchAudit().catch(() => {});
      fetchRmmAlertBadge().catch(() => {});
      fetchPendingPower().catch(() => {});
    }
  }, 5000);

  /* ==================== FIRST-CLASS PATCH MANAGEMENT, CLOUD BACKUP & TICKETS ==================== */
  function fmtBytesShort(b) {
    const n = Number(b) || 0;
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }

  async function loadPatchMatrix() {
    const r = await api('/api/rmm/patches/summary');
    if (!r.ok || !r.data) return;
    const t = r.data.totals || {};
    if ($('pm-kpi-compliant')) $('pm-kpi-compliant').textContent = `${t.compliant_nodes || 0} / ${t.total_nodes || 0}`;
    if ($('pm-kpi-scanned')) $('pm-kpi-scanned').textContent = `${t.scanned_nodes || 0} scanned`;
    if ($('pm-kpi-critical')) {
      $('pm-kpi-critical').textContent = String(t.critical_updates || 0);
      $('pm-kpi-critical').style.color = (t.critical_updates || 0) > 0 ? 'var(--danger)' : '';
    }
    if ($('pm-kpi-pending')) {
      $('pm-kpi-pending').textContent = String(t.pending_updates || 0);
      $('pm-kpi-pending').style.color = (t.pending_updates || 0) > 0 ? 'var(--warn)' : '';
    }
    const rows = r.data.nodes || [];
    const tbody = $('pm-matrix-tbody');
    if (!tbody) return;
    tbody.innerHTML = rows.length ? rows.map(n => {
      const compPill = n.compliance === 'compliant' ? '<span class="pill-ok">Compliant</span>'
        : n.compliance === 'critical' ? '<span class="pill-danger">Critical Missing</span>'
        : n.compliance === 'pending' ? '<span class="pill-warn">Updates Pending</span>'
        : '<span class="pill-neutral">Not Scanned</span>';
      const stPill = n.online ? '<span class="pill-ok">Online</span>' : '<span class="pill-neutral">Offline</span>';
      return `<tr>
        <td class="mono" style="color:var(--text);font-weight:600;">${esc(n.node_id)}</td>
        <td>${stPill}</td>
        <td>${compPill}</td>
        <td class="mono" style="color:${n.critical_count > 0 ? 'var(--danger)' : 'var(--text-3)'};">${n.critical_count || 0}</td>
        <td class="mono">${n.pending_count || 0}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(n.last_scan || 'Never')}</td>
        <td style="text-align:right;white-space:nowrap;">
          <button class="btn btn-xs" data-pm-scan="${esc(n.node_id)}" ${n.online ? '' : 'disabled'}>Scan</button>
          <button class="btn btn-xs btn-primary" data-pm-inst="${esc(n.node_id)}" ${n.online ? '' : 'disabled'}>Install Critical</button>
        </td>
      </tr>`;
    }).join('') : '<tr><td colspan="7" style="color:var(--text-3);padding:14px;">No nodes registered yet.</td></tr>';
    tbody.querySelectorAll('[data-pm-scan]').forEach(btn => {
      btn.onclick = async () => {
        if ($('rmm-ops-node')) $('rmm-ops-node').value = btn.dataset.pmScan;
        await runRmmCachedAction('patch.scan', {}, 'Patch Scan');
        loadPatchMatrix();
      };
    });
    tbody.querySelectorAll('[data-pm-inst]').forEach(btn => {
      btn.onclick = async () => {
        if ($('rmm-ops-node')) $('rmm-ops-node').value = btn.dataset.pmInst;
        await runRmmCachedAction('patch.install', { critical_only: true }, 'Install Critical Patches');
        loadPatchMatrix();
      };
    });
  }
  if ($('pm-refresh-matrix-btn')) $('pm-refresh-matrix-btn').onclick = () => loadPatchMatrix();
  if ($('pm-scan-all-btn')) $('pm-scan-all-btn').onclick = async () => {
    const online = (state.nodes || []).filter(n => n.online);
    if (!online.length) return toast('No online nodes to scan', 'warn');
    toast(`Scanning patches on ${online.length} online node(s)...`, 'ok');
    for (const n of online) {
      if ($('rmm-ops-node')) $('rmm-ops-node').value = n.node_id;
      await runRmmCachedAction('patch.scan', {}, `Patch Scan (${n.node_id})`);
    }
    loadPatchMatrix();
  };

  async function loadBackupsView() {
    const r = await api('/api/rmm/backups/jobs');
    if (!r.ok || !r.data) return;
    const targets = r.data.targets || [];
    const jobs = r.data.jobs || [];
    const runs = r.data.runs || [];
    if ($('bkp-kpi-targets')) $('bkp-kpi-targets').textContent = String(targets.length);
    if ($('bkp-kpi-jobs')) $('bkp-kpi-jobs').textContent = String(jobs.length);
    if ($('bkp-kpi-runs')) $('bkp-kpi-runs').textContent = String(runs.length);
    const okRuns = runs.filter(x => x.status === 'ok').length;
    if ($('bkp-kpi-ok-rate')) $('bkp-kpi-ok-rate').textContent = runs.length ? `${Math.round(100 * okRuns / runs.length)}% success rate` : 'SHA-256 verified';

    const jNode = $('bkp-j-node');
    if (jNode) {
      const prev = jNode.value;
      jNode.innerHTML = '<option value="master">Master Server (SQLite DB)</option>' +
        (state.nodes || []).map(n => `<option value="${esc(n.node_id)}">${esc(n.node_id)}${n.online ? '' : ' (offline)'}</option>`).join('');
      if (prev) jNode.value = prev;
    }
    const jTgt = $('bkp-j-target');
    if (jTgt) {
      const prev = jTgt.value;
      jTgt.innerHTML = '<option value="0">Local Verified Staging (.mast_backups)</option>' +
        targets.map(t => `<option value="${t.id}">${esc(t.name)} (${esc(t.provider)})</option>`).join('');
      if (prev) jTgt.value = prev;
    }

    const jt = $('bkp-jobs-tbody');
    if (jt) {
      jt.innerHTML = jobs.length ? jobs.map(j => {
        const pill = j.last_status === 'ok' ? '<span class="pill-ok">OK</span>'
          : j.last_status === 'failed' ? '<span class="pill-danger">Failed</span>'
          : j.last_status === 'awaiting_approval' ? '<span class="pill-warn">Awaiting Approval</span>'
          : '<span class="pill-neutral">Never Run</span>';
        return `<tr>
          <td style="font-weight:600;color:var(--text);">${esc(j.name)}</td>
          <td class="mono">${esc(j.node_id)}</td>
          <td>${esc(j.target_name)}</td>
          <td class="mono" style="font-size:12px;">${esc(j.schedule_expr)}</td>
          <td>${pill}</td>
          <td class="mono" style="font-size:12px;">${j.last_size_bytes ? fmtBytesShort(j.last_size_bytes) : '-'}</td>
          <td style="text-align:right;white-space:nowrap;">
            <button class="btn btn-xs btn-primary" data-bkp-run="${j.id}">Run Now</button>
            <button class="btn btn-xs btn-danger" data-bkp-jdel="${j.id}">Delete</button>
          </td>
        </tr>`;
      }).join('') : '<tr><td colspan="7" style="color:var(--text-3);padding:14px;">No backup jobs configured yet.</td></tr>';
      jt.querySelectorAll('[data-bkp-run]').forEach(btn => {
        btn.onclick = async () => {
          const job = jobs.find(x => String(x.id) === btn.dataset.bkpRun);
          if (!job) return;
          toast(`Starting backup job "${job.name}"...`, 'ok');
          const res = await api('/api/rmm/backups/run', {
            method: 'POST',
            body: JSON.stringify({ job_id: job.id, node_id: job.node_id, target_id: job.target_id, source_paths: job.source_paths || [] })
          });
          if (res.status === 202 || res.data?.requires_approval) {
            toast('Backup queued for operator approval (Hybrid policy)', 'warn');
            fetchApprovals().catch(() => {});
          } else if (res.ok && res.data?.ok) {
            toast(res.data.summary || 'Backup snapshot completed', 'ok');
          } else {
            toast(res.data?.error || 'Backup run failed', 'danger');
          }
          loadBackupsView();
        };
      });
      jt.querySelectorAll('[data-bkp-jdel]').forEach(btn => {
        btn.onclick = async () => {
          const res = await api('/api/rmm/backups/jobs/delete', { method: 'POST', body: JSON.stringify({ id: Number(btn.dataset.bkpJdel) }) });
          if (res.ok) { toast('Backup job deleted', 'ok'); loadBackupsView(); }
        };
      });
    }

    const tt = $('bkp-targets-tbody');
    if (tt) {
      tt.innerHTML = targets.length ? targets.map(t => `<tr>
        <td style="font-weight:600;color:var(--text);">${esc(t.name)}</td>
        <td><span class="pill-neutral">${esc(t.provider)}</span></td>
        <td class="mono" style="font-size:11.5px;">${esc(t.bucket || t.endpoint_url || '-')}</td>
        <td class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(t.access_key_masked || (t.has_secret_key ? 'Encrypted' : '-'))}</td>
        <td style="text-align:right;"><button class="btn btn-xs btn-danger" data-bkp-tdel="${t.id}">Remove</button></td>
      </tr>`).join('') : '<tr><td colspan="5" style="color:var(--text-3);padding:14px;">No cloud targets added yet.</td></tr>';
      tt.querySelectorAll('[data-bkp-tdel]').forEach(btn => {
        btn.onclick = async () => {
          const res = await api('/api/rmm/backups/targets/delete', { method: 'POST', body: JSON.stringify({ id: Number(btn.dataset.bkpTdel) }) });
          if (res.ok) { toast('Cloud target removed', 'ok'); loadBackupsView(); }
        };
      });
    }

    const rt = $('bkp-runs-tbody');
    if (rt) {
      rt.innerHTML = runs.length ? runs.map(x => {
        const pill = x.status === 'ok' ? '<span class="pill-ok">OK</span>'
          : x.status === 'awaiting_approval' ? '<span class="pill-warn">Pending</span>'
          : '<span class="pill-danger">Failed</span>';
        return `<tr>
          <td class="mono" style="font-size:11.5px;color:var(--text);">${esc(x.snapshot_id || x.job_name)}</td>
          <td class="mono" style="font-size:11.5px;">${esc(x.node_id)}</td>
          <td>${pill}</td>
          <td class="mono" style="font-size:11.5px;">${fmtBytesShort(x.bytes_backed_up)}</td>
          <td class="mono" style="font-size:11px;color:var(--text-3);" title="${esc(x.sha256 || '')}">${esc((x.sha256 || '-').slice(0, 14))}</td>
        </tr>`;
      }).join('') : '<tr><td colspan="5" style="color:var(--text-3);padding:14px;">No backup snapshots yet.</td></tr>';
    }
  }
  if ($('bkp-refresh-btn')) $('bkp-refresh-btn').onclick = () => loadBackupsView();
  if ($('bkp-run-master-btn')) $('bkp-run-master-btn').onclick = async () => {
    const res = await api('/api/rmm/backups/run', { method: 'POST', body: JSON.stringify({ node_id: 'master', target_id: 0 }) });
    if (res.ok && res.data?.ok) toast(res.data.summary || 'Master snapshot created', 'ok');
    else toast(res.data?.error || 'Master backup failed', 'danger');
    loadBackupsView();
  };
  if ($('bkp-t-save-btn')) $('bkp-t-save-btn').onclick = async () => {
    const name = $('bkp-t-name')?.value.trim();
    if (!name) return toast('Enter target name', 'warn');
    const res = await api('/api/rmm/backups/targets/save', {
      method: 'POST',
      body: JSON.stringify({
        name,
        provider: $('bkp-t-provider')?.value || 's3',
        endpoint_url: $('bkp-t-endpoint')?.value.trim() || '',
        bucket: $('bkp-t-bucket')?.value.trim() || '',
        access_key: $('bkp-t-ak')?.value.trim() || '',
        secret_key: $('bkp-t-sk')?.value || '',
        retention_days: Number($('bkp-t-ret')?.value) || 30,
        enabled: true
      })
    });
    if (res.ok && res.data?.ok) {
      toast('Cloud backup target saved (credentials encrypted)', 'ok');
      ['bkp-t-name', 'bkp-t-endpoint', 'bkp-t-bucket', 'bkp-t-ak', 'bkp-t-sk'].forEach(id => { if ($(id)) $(id).value = ''; });
      loadBackupsView();
    } else toast(res.data?.error || 'Failed to save target', 'danger');
  };
  if ($('bkp-j-save-btn')) $('bkp-j-save-btn').onclick = async () => {
    const name = $('bkp-j-name')?.value.trim();
    if (!name) return toast('Enter job name', 'warn');
    const paths = ($('bkp-j-paths')?.value || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const res = await api('/api/rmm/backups/jobs/save', {
      method: 'POST',
      body: JSON.stringify({
        name,
        node_id: $('bkp-j-node')?.value || 'master',
        target_id: Number($('bkp-j-target')?.value) || 0,
        schedule_expr: $('bkp-j-sched')?.value || 'Daily 02:00',
        retention_count: Number($('bkp-j-ret')?.value) || 14,
        source_paths: paths,
        enabled: true
      })
    });
    if (res.ok && res.data?.ok) {
      toast('Backup job created', 'ok');
      if ($('bkp-j-name')) $('bkp-j-name').value = '';
      loadBackupsView();
    } else toast(res.data?.error || 'Failed to create backup job', 'danger');
  };

  let allTicketsCache = [];
  let selectedTicketId = 0;
  async function loadTicketsView() {
    const r = await api('/api/rmm/tickets');
    if (!r.ok || !r.data) return;
    allTicketsCache = r.data.tickets || [];
    const openCnt = allTicketsCache.filter(t => t.status === 'open').length;
    const progCnt = allTicketsCache.filter(t => t.status === 'in_progress').length;
    const critCnt = allTicketsCache.filter(t => (t.priority === 'critical' || t.priority === 'high') && t.status !== 'resolved' && t.status !== 'closed').length;
    const resCnt = allTicketsCache.filter(t => t.status === 'resolved' || t.status === 'closed').length;
    setNavCount('nav-tickets-badge', openCnt + progCnt, `${openCnt + progCnt} active tickets`);
    if ($('tk-kpi-open')) $('tk-kpi-open').textContent = String(openCnt);
    if ($('tk-kpi-progress')) $('tk-kpi-progress').textContent = String(progCnt);
    if ($('tk-kpi-crit')) {
      $('tk-kpi-crit').textContent = String(critCnt);
      $('tk-kpi-crit').style.color = critCnt > 0 ? 'var(--danger)' : '';
    }
    if ($('tk-kpi-resolved')) $('tk-kpi-resolved').textContent = String(resCnt);

    const nSel = $('tk-new-node');
    if (nSel) {
      const prev = nSel.value;
      nSel.innerHTML = '<option value="">None (General)</option>' +
        (state.nodes || []).map(n => `<option value="${esc(n.node_id)}">${esc(n.node_id)}</option>`).join('');
      if (prev) nSel.value = prev;
    }
    renderTicketsList();
  }
  function renderTicketsList() {
    const q = ($('tk-search')?.value || '').trim().toLowerCase();
    const stF = $('tk-filter-status')?.value || 'all';
    const prF = $('tk-filter-prio')?.value || 'all';
    const filtered = allTicketsCache.filter(t => {
      if (stF !== 'all' && t.status !== stF) return false;
      if (prF !== 'all' && t.priority !== prF) return false;
      if (q && !`${t.id} ${t.title} ${t.node_id} ${t.assignee} ${t.description}`.toLowerCase().includes(q)) return false;
      return true;
    });
    if ($('tk-count-lbl')) $('tk-count-lbl').textContent = `${filtered.length} ticket${filtered.length === 1 ? '' : 's'}`;
    const host = $('tk-list-host');
    if (!host) return;
    host.innerHTML = filtered.length ? filtered.map(t => {
      const pCls = t.priority === 'critical' ? 'pill-danger' : t.priority === 'high' ? 'pill-warn' : 'pill-neutral';
      const sCls = t.status === 'resolved' || t.status === 'closed' ? 'pill-ok' : t.status === 'in_progress' ? 'pill-warn' : 'pill-neutral';
      return `<div class="ticket-row${t.id === selectedTicketId ? ' selected' : ''}" data-tk-id="${t.id}">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;">
          <span style="font-weight:600;color:var(--text);font-size:13.5px;">#${t.id} · ${esc(t.title)}</span>
          <span class="${pCls}">${esc(t.priority)}</span>
        </div>
        <div style="display:flex;align-items:center;gap:8px;font-size:11.5px;color:var(--text-3);">
          <span class="${sCls}">${esc(t.status)}</span>
          ${t.node_id ? `<span class="mono">${esc(t.node_id)}</span>` : ''}
          ${t.assignee ? `<span>→ ${esc(t.assignee)}</span>` : ''}
          <span class="mono" style="margin-left:auto;">${esc((t.updated_at || t.created_at || '').slice(0, 16))}</span>
        </div>
      </div>`;
    }).join('') : '<div style="padding:24px;text-align:center;color:var(--text-3);">No matching tickets.</div>';
    host.querySelectorAll('[data-tk-id]').forEach(row => {
      row.onclick = () => selectTicket(Number(row.dataset.tkId));
    });
  }
  async function selectTicket(id) {
    selectedTicketId = id;
    renderTicketsList();
    const t = allTicketsCache.find(x => x.id === id);
    if (!t) {
      $('tk-detail-empty')?.classList.remove('hidden');
      $('tk-detail-body')?.classList.add('hidden');
      return;
    }
    $('tk-detail-empty')?.classList.add('hidden');
    $('tk-detail-body')?.classList.remove('hidden');
    $('tk-det-id').textContent = `TICKET #${t.id} · Created by ${t.created_by || 'operator'}`;
    $('tk-det-title').textContent = t.title || '';
    const pp = $('tk-det-prio-pill');
    pp.textContent = t.priority || 'medium';
    pp.className = t.priority === 'critical' ? 'pill-danger' : t.priority === 'high' ? 'pill-warn' : 'pill-neutral';
    $('tk-det-meta').innerHTML = [
      t.node_id ? `<span class="node-meta-chip mono">Node: ${esc(t.node_id)}</span>` : '',
      `<span class="node-meta-chip mono">Created: ${esc((t.created_at || '').slice(0, 19))}</span>`,
      t.external_ref ? `<span class="node-meta-chip mono">PSA: ${esc(t.external_ref)}</span>` : ''
    ].filter(Boolean).join('');
    $('tk-det-desc').textContent = t.description || '(No description provided)';
    $('tk-det-status').value = t.status || 'open';
    $('tk-det-assignee').value = t.assignee || '';
    await loadTicketComments(id);
  }
  async function loadTicketComments(id) {
    const r = await api('/api/rmm/tickets/comments?ticket_id=' + encodeURIComponent(id));
    const list = $('tk-comments-list');
    if (!list) return;
    const cmts = (r.ok && r.data?.comments) ? r.data.comments : [];
    list.innerHTML = cmts.length ? cmts.map(c => `<div class="ticket-comment${c.internal_note ? ' internal' : ''}">
      <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--text-3);margin-bottom:4px;">
        <span style="font-weight:600;color:var(--text);">${esc(c.author)} <span style="font-weight:400;color:var(--text-3);">(${esc(c.author_role)}${c.internal_note ? ' · Internal' : ''})</span></span>
        <span class="mono">${esc((c.created_at || '').slice(0, 19))}</span>
      </div>
      <div style="font-size:13px;color:var(--text-2);white-space:pre-wrap;">${esc(c.body)}</div>
    </div>`).join('') : '<div style="font-size:12px;color:var(--text-3);padding:8px 0;">No comments yet.</div>';
  }
  ['tk-search', 'tk-filter-status', 'tk-filter-prio'].forEach(id => {
    const el = $(id);
    if (el) el.oninput = el.onchange = () => renderTicketsList();
  });
  if ($('tk-refresh-btn')) $('tk-refresh-btn').onclick = () => loadTicketsView();
  if ($('tk-new-toggle-btn')) $('tk-new-toggle-btn').onclick = () => $('tk-create-card')?.classList.toggle('hidden');
  if ($('tk-create-cancel')) $('tk-create-cancel').onclick = () => $('tk-create-card')?.classList.add('hidden');
  if ($('tk-create-submit')) $('tk-create-submit').onclick = async () => {
    const title = $('tk-new-title')?.value.trim();
    if (!title) return toast('Enter ticket title', 'warn');
    const res = await api('/api/rmm/tickets/create', {
      method: 'POST',
      body: JSON.stringify({
        title,
        node_id: $('tk-new-node')?.value || '',
        priority: $('tk-new-prio')?.value || 'medium',
        description: $('tk-new-desc')?.value.trim() || ''
      })
    });
    if (res.ok && res.data?.ok) {
      toast(`Ticket #${res.data.id} created`, 'ok');
      $('tk-new-title').value = '';
      $('tk-new-desc').value = '';
      $('tk-create-card')?.classList.add('hidden');
      await loadTicketsView();
      selectTicket(res.data.id);
    } else toast(res.data?.error || 'Failed to create ticket', 'danger');
  };
  if ($('tk-det-save-btn')) $('tk-det-save-btn').onclick = async () => {
    if (!selectedTicketId) return;
    const res = await api('/api/rmm/tickets/status', {
      method: 'POST',
      body: JSON.stringify({ id: selectedTicketId, status: $('tk-det-status').value, assignee: $('tk-det-assignee').value.trim() })
    });
    if (res.ok && res.data?.ok) { toast('Ticket updated', 'ok'); await loadTicketsView(); selectTicket(selectedTicketId); }
    else toast(res.data?.error || 'Update failed', 'danger');
  };
  if ($('tk-det-del-btn')) $('tk-det-del-btn').onclick = async () => {
    if (!selectedTicketId) return;
    const res = await api('/api/rmm/tickets/delete', { method: 'POST', body: JSON.stringify({ id: selectedTicketId }) });
    if (res.ok && res.data?.ok) { toast('Ticket deleted', 'ok'); selectedTicketId = 0; $('tk-detail-empty')?.classList.remove('hidden'); $('tk-detail-body')?.classList.add('hidden'); loadTicketsView(); }
    else toast(res.data?.error || 'Delete failed', 'danger');
  };
  if ($('tk-comment-send')) $('tk-comment-send').onclick = async () => {
    if (!selectedTicketId) return;
    const body = $('tk-comment-input')?.value.trim();
    if (!body) return toast('Enter a comment', 'warn');
    const res = await api('/api/rmm/tickets/comment', {
      method: 'POST',
      body: JSON.stringify({ ticket_id: selectedTicketId, body, internal_note: !!$('tk-comment-internal')?.checked })
    });
    if (res.ok && res.data?.ok) {
      $('tk-comment-input').value = '';
      await loadTicketComments(selectedTicketId);
    } else toast(res.data?.error || 'Failed to post comment', 'danger');
  };

  /* ==================== MAIN SETTINGS ENGINE (SLIDE TOGGLES + LIVE VARS) ==================== */
  const MAIN_SETTINGS_KEY = 'mast_main_settings_v7';
  const DEFAULT_MAIN_SETTINGS = {
    physics: true,
    glass: true,
    light: false,
    showActivity: true,
    compact: false,
    slidePower: true,
    cornerGap: 1.33,
    cardRadius: 22,
    autoSync: true,
    syncIntervalSec: 5,
    cpuWarn: 80, cpuCrit: 92,
    ramWarn: 80, ramCrit: 92,
    diskWarn: 80, diskCrit: 92,
    tempWarn: 75, tempCrit: 88,
    desktopFps: 12,
    desktopQuality: 70,
    powerGraceSec: 15
  };
  let mainSettings = Object.assign({}, DEFAULT_MAIN_SETTINGS);
  try {
    const raw = localStorage.getItem(MAIN_SETTINGS_KEY);
    if (raw) mainSettings = Object.assign({}, DEFAULT_MAIN_SETTINGS, JSON.parse(raw));
  } catch (_) {}
  function getMainSettings() { return mainSettings; }

  let liveSyncTimer = null;
  function restartAutoSyncTimer() {
    if (liveSyncTimer) { clearInterval(liveSyncTimer); liveSyncTimer = null; }
    const ms = Math.max(2000, (Number(mainSettings.syncIntervalSec) || 5) * 1000);
    liveSyncTimer = setInterval(() => {
      if (!$('app-shell').classList.contains('hidden') && $('auto-sync-toggle')?.checked) {
        fetchNodes().catch(() => {});
        fetchApprovals().catch(() => {});
        fetchAudit().catch(() => {});
        fetchRmmAlertBadge().catch(() => {});
        fetchPendingPower().catch(() => {});
      }
    }, ms);
  }

  function applyMainSettings(persist = false) {
    const root = document.documentElement;
    root.setAttribute('data-physics', mainSettings.physics ? 'on' : 'off');
    root.setAttribute('data-glass', mainSettings.glass ? 'on' : 'off');
    root.setAttribute('data-compact', mainSettings.compact ? 'on' : 'off');
    root.style.setProperty('--corner-gap', `${Number(mainSettings.cornerGap ?? 1.33)}px`);
    root.style.setProperty('--card-radius', `${Number(mainSettings.cardRadius ?? 22)}px`);
    applyTheme(mainSettings.light ? 'light' : 'dark');
    state.showActivity = !!mainSettings.showActivity;
    try { localStorage.setItem('mass_show_activity', state.showActivity ? '1' : '0'); } catch (_) {}
    const actPanel = $('activity-panel');
    if (actPanel) actPanel.classList.toggle('hidden', !state.showActivity);
    if ($('auto-sync-toggle')) $('auto-sync-toggle').checked = !!mainSettings.autoSync;
    if ($('desk-fps')) $('desk-fps').value = String(mainSettings.desktopFps || 12);
    if ($('desk-quality')) $('desk-quality').value = String(mainSettings.desktopQuality || 70);
    restartAutoSyncTimer();

    const boolMap = {
      'mset-bool-physics': 'physics',
      'mset-bool-glass': 'glass',
      'mset-bool-light': 'light',
      'mset-bool-activity': 'showActivity',
      'mset-bool-compact': 'compact',
      'mset-bool-slidepower': 'slidePower',
      'mset-bool-autosync': 'autoSync'
    };
    Object.entries(boolMap).forEach(([id, key]) => {
      const el = $(id);
      if (el) el.setAttribute('aria-checked', String(!!mainSettings[key]));
    });
    const varMap = {
      'mset-var-gap': 'cornerGap',
      'mset-var-radius': 'cardRadius',
      'mset-var-syncsec': 'syncIntervalSec',
      'mset-var-cpu-warn': 'cpuWarn',
      'mset-var-cpu-crit': 'cpuCrit',
      'mset-var-ram-warn': 'ramWarn',
      'mset-var-ram-crit': 'ramCrit',
      'mset-var-disk-warn': 'diskWarn',
      'mset-var-disk-crit': 'diskCrit',
      'mset-var-temp-warn': 'tempWarn',
      'mset-var-temp-crit': 'tempCrit',
      'mset-var-fps': 'desktopFps',
      'mset-var-qual': 'desktopQuality',
      'mset-var-powersec': 'powerGraceSec'
    };
    Object.entries(varMap).forEach(([id, key]) => {
      const el = $(id);
      if (el && document.activeElement !== el) el.value = String(mainSettings[key]);
    });
    if (persist) {
      try { localStorage.setItem(MAIN_SETTINGS_KEY, JSON.stringify(mainSettings)); } catch (_) {}
    }
    requestAnimationFrame(repositionAllThumbs);
  }

  [
    ['mset-bool-physics', 'physics'],
    ['mset-bool-glass', 'glass'],
    ['mset-bool-light', 'light'],
    ['mset-bool-activity', 'showActivity'],
    ['mset-bool-compact', 'compact'],
    ['mset-bool-slidepower', 'slidePower'],
    ['mset-bool-autosync', 'autoSync']
  ].forEach(([id, key]) => {
    const el = $(id);
    if (el) el.onclick = () => {
      mainSettings[key] = !mainSettings[key];
      applyMainSettings(true);
    };
  });

  if ($('mset-save-btn')) $('mset-save-btn').onclick = () => {
    mainSettings.cornerGap = Math.max(0, Math.min(8, Number($('mset-var-gap')?.value ?? 1.33)));
    mainSettings.cardRadius = Math.max(8, Math.min(32, Number($('mset-var-radius')?.value ?? 22)));
    mainSettings.syncIntervalSec = Math.max(2, Math.min(120, Number($('mset-var-syncsec')?.value ?? 5)));
    mainSettings.cpuWarn = Number($('mset-var-cpu-warn')?.value ?? 80);
    mainSettings.cpuCrit = Number($('mset-var-cpu-crit')?.value ?? 92);
    mainSettings.ramWarn = Number($('mset-var-ram-warn')?.value ?? 80);
    mainSettings.ramCrit = Number($('mset-var-ram-crit')?.value ?? 92);
    mainSettings.diskWarn = Number($('mset-var-disk-warn')?.value ?? 80);
    mainSettings.diskCrit = Number($('mset-var-disk-crit')?.value ?? 92);
    mainSettings.tempWarn = Number($('mset-var-temp-warn')?.value ?? 75);
    mainSettings.tempCrit = Number($('mset-var-temp-crit')?.value ?? 88);
    mainSettings.desktopFps = Math.max(1, Math.min(30, Number($('mset-var-fps')?.value ?? 12)));
    mainSettings.desktopQuality = Math.max(10, Math.min(100, Number($('mset-var-qual')?.value ?? 70)));
    mainSettings.powerGraceSec = Math.max(0, Math.min(600, Number($('mset-var-powersec')?.value ?? 15)));
    applyMainSettings(true);
    toast('Main Settings saved and applied', 'ok');
  };
  if ($('mset-reset-btn')) $('mset-reset-btn').onclick = () => {
    mainSettings = Object.assign({}, DEFAULT_MAIN_SETTINGS);
    applyMainSettings(true);
    toast('Main Settings reset to defaults', 'ok');
  };
  applyMainSettings(false);

  /* ==================== UNIFIED SCHEMA-DRIVEN SETTINGS ENGINE ==================== */
  const unifiedCfg = {
    schema: [],
    values: {},
    sources: {},
    secretsConfigured: {},
    draft: {},
    errors: {},
    restartRequired: false,
    pendingRestartKeys: [],
    activeCategory: 'All',
    searchQuery: '',
    revealedSecrets: {}
  };

  function deepEq(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
  }

  function hydrateUnifiedSettings(payload) {
    unifiedCfg.schema = Array.isArray(payload.schema) ? payload.schema : [];
    unifiedCfg.values = payload.values && typeof payload.values === 'object' ? Object.assign({}, payload.values) : {};
    unifiedCfg.sources = payload.sources && typeof payload.sources === 'object' ? Object.assign({}, payload.sources) : {};
    unifiedCfg.secretsConfigured = payload.secrets_configured && typeof payload.secrets_configured === 'object' ? Object.assign({}, payload.secrets_configured) : {};
    unifiedCfg.restartRequired = !!payload.restart_required;
    unifiedCfg.pendingRestartKeys = Array.isArray(payload.pending_restart_keys) ? payload.pending_restart_keys : [];
    unifiedCfg.draft = {};
    unifiedCfg.errors = {};

    const v = unifiedCfg.values;
    if (v['ui.liquid_physics'] !== undefined) mainSettings.physics = !!v['ui.liquid_physics'];
    if (v['ui.liquid_glass'] !== undefined) mainSettings.glass = !!v['ui.liquid_glass'];
    if (v['ui.theme'] !== undefined) mainSettings.light = (v['ui.theme'] === 'light');
    if (v['ui.show_activity_panel'] !== undefined) mainSettings.showActivity = !!v['ui.show_activity_panel'];
    if (v['ui.compact_cards'] !== undefined) mainSettings.compact = !!v['ui.compact_cards'];
    if (v['ui.slide_to_power'] !== undefined) mainSettings.slidePower = !!v['ui.slide_to_power'];
    if (v['ui.corner_gap_px'] !== undefined) mainSettings.cornerGap = Number(v['ui.corner_gap_px']);
    if (v['ui.card_radius_px'] !== undefined) mainSettings.cardRadius = Number(v['ui.card_radius_px']);
    if (v['ui.auto_sync'] !== undefined) mainSettings.autoSync = !!v['ui.auto_sync'];
    if (v['ui.auto_sync_interval_sec'] !== undefined) mainSettings.syncIntervalSec = Number(v['ui.auto_sync_interval_sec']);
    if (v['ui.desktop_default_fps'] !== undefined) mainSettings.desktopFps = Number(v['ui.desktop_default_fps']);
    if (v['ui.desktop_default_quality'] !== undefined) mainSettings.desktopQuality = Number(v['ui.desktop_default_quality']);
    if (v['security.power_grace_sec'] !== undefined) mainSettings.powerGraceSec = Number(v['security.power_grace_sec']);
    if (v['thresholds.cpu_warn_pct'] !== undefined) mainSettings.cpuWarn = Number(v['thresholds.cpu_warn_pct']);
    if (v['thresholds.cpu_crit_pct'] !== undefined) mainSettings.cpuCrit = Number(v['thresholds.cpu_crit_pct']);
    if (v['thresholds.ram_warn_pct'] !== undefined) mainSettings.ramWarn = Number(v['thresholds.ram_warn_pct']);
    if (v['thresholds.ram_crit_pct'] !== undefined) mainSettings.ramCrit = Number(v['thresholds.ram_crit_pct']);
    if (v['thresholds.disk_warn_pct'] !== undefined) mainSettings.diskWarn = Number(v['thresholds.disk_warn_pct']);
    if (v['thresholds.disk_crit_pct'] !== undefined) mainSettings.diskCrit = Number(v['thresholds.disk_crit_pct']);
    if (v['thresholds.temp_warn_c'] !== undefined) mainSettings.tempWarn = Number(v['thresholds.temp_warn_c']);
    if (v['thresholds.temp_crit_c'] !== undefined) mainSettings.tempCrit = Number(v['thresholds.temp_crit_c']);
    applyMainSettings(true);
    renderUnifiedSettings();
  }

  function currentSettingVal(key) {
    return Object.prototype.hasOwnProperty.call(unifiedCfg.draft, key) ? unifiedCfg.draft[key] : unifiedCfg.values[key];
  }

  function setDraftVal(key, val) {
    if (deepEq(val, unifiedCfg.values[key])) {
      delete unifiedCfg.draft[key];
    } else {
      unifiedCfg.draft[key] = val;
    }
    delete unifiedCfg.errors[key];
    updateUnifiedDirtyBar();
  }

  function updateUnifiedDirtyBar() {
    const cnt = Object.keys(unifiedCfg.draft).length;
    const bar = $('uset-dirty-bar');
    if (bar) bar.classList.toggle('hidden', cnt === 0);
    if ($('uset-dirty-count')) $('uset-dirty-count').textContent = `${cnt} unsaved change${cnt === 1 ? '' : 's'}`;
  }

  function renderUnifiedSettings() {
    const rb = $('uset-restart-banner');
    if (rb) {
      rb.classList.toggle('hidden', !unifiedCfg.restartRequired);
      if ($('uset-restart-keys')) {
        $('uset-restart-keys').textContent = unifiedCfg.pendingRestartKeys.length
          ? 'Pending restart keys: ' + unifiedCfg.pendingRestartKeys.join(', ')
          : '';
      }
    }

    const rail = $('uset-cat-rail');
    const host = $('uset-list-host');
    if (!rail || !host) return;
    const cats = ['All'];
    unifiedCfg.schema.forEach(d => { if (!cats.includes(d.category)) cats.push(d.category); });

    rail.innerHTML = cats.map(c => {
      const modCnt = unifiedCfg.schema.filter(d => (c === 'All' || d.category === c) && !d.isSecret && !deepEq(currentSettingVal(d.key), d.defaultValue)).length;
      return `<button class="uset-cat-btn${unifiedCfg.activeCategory === c ? ' active' : ''}" data-uset-cat="${esc(c)}">
        <span>${esc(c)}</span>
        ${modCnt > 0 ? `<span class="pill-warn" style="font-size:10px;padding:1px 6px;">${modCnt}</span>` : ''}
      </button>`;
    }).join('');
    rail.querySelectorAll('[data-uset-cat]').forEach(btn => {
      btn.onclick = () => { unifiedCfg.activeCategory = btn.dataset.usetCat; renderUnifiedSettings(); };
    });

    const q = (unifiedCfg.searchQuery || '').trim().toLowerCase();
    const visible = unifiedCfg.schema.filter(d => {
      if (!q && unifiedCfg.activeCategory !== 'All' && d.category !== unifiedCfg.activeCategory) return false;
      if (q && !`${d.key} ${d.label} ${d.description} ${d.category}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (!visible.length) {
      host.innerHTML = '<div style="padding:28px;text-align:center;color:var(--text-3);">No settings match your filter.</div>';
      updateUnifiedDirtyBar();
      return;
    }

    host.innerHTML = visible.map(d => {
      const val = currentSettingVal(d.key);
      const isModified = d.isSecret ? !!unifiedCfg.secretsConfigured[d.key] : !deepEq(val, d.defaultValue);
      const isDirty = Object.prototype.hasOwnProperty.call(unifiedCfg.draft, d.key);
      const src = unifiedCfg.sources[d.key] || 'default';
      const err = unifiedCfg.errors[d.key] || '';
      const v = d.validation || {};

      let ctrlHtml = '';
      if (d.type === 'boolean') {
        ctrlHtml = `<button class="apple-switch" role="switch" aria-checked="${val ? 'true' : 'false'}" data-uset-bool="${esc(d.key)}"></button>`;
      } else if (d.type === 'enum' && Array.isArray(v.enum)) {
        if (v.enum.length <= 4) {
          ctrlHtml = `<div class="uset-enum-seg">${v.enum.map(opt =>
            `<button class="uset-enum-opt${String(val) === String(opt) ? ' active' : ''}" data-uset-enum="${esc(d.key)}" data-uset-opt="${esc(opt)}">${esc(opt)}</button>`
          ).join('')}</div>`;
        } else {
          ctrlHtml = `<select class="select select-sm" style="width:170px;" data-uset-select="${esc(d.key)}">${v.enum.map(opt =>
            `<option value="${esc(opt)}"${String(val) === String(opt) ? ' selected' : ''}>${esc(opt)}</option>`
          ).join('')}</select>`;
        }
      } else if (d.type === 'number') {
        const step = String(d.defaultValue).includes('.') ? '0.01' : '1';
        ctrlHtml = `<input type="number" step="${step}" ${v.min !== undefined ? `min="${v.min}"` : ''} ${v.max !== undefined ? `max="${v.max}"` : ''} class="input input-sm mono mset-var-input" data-uset-num="${esc(d.key)}" value="${esc(String(val ?? d.defaultValue))}">`;
      } else if (d.type === 'json') {
        const jtxt = typeof val === 'string' ? val : JSON.stringify(val ?? d.defaultValue);
        ctrlHtml = `<textarea class="textarea mono" rows="2" style="width:260px;font-size:11.5px;" data-uset-json="${esc(d.key)}">${esc(jtxt)}</textarea>`;
      } else if (d.isSecret) {
        const rev = !!unifiedCfg.revealedSecrets[d.key];
        ctrlHtml = `<div style="display:flex;gap:6px;align-items:center;">
          <input type="${rev ? 'text' : 'password'}" class="input input-sm mono" style="width:190px;" data-uset-str="${esc(d.key)}" value="${esc(String(val ?? ''))}" placeholder="${unifiedCfg.secretsConfigured[d.key] ? 'Saved (leave blank to keep)' : 'Not set'}">
          <button class="btn btn-xs" data-uset-reveal="${esc(d.key)}">${rev ? 'Hide' : 'Show'}</button>
        </div>`;
      } else {
        ctrlHtml = `<input type="text" class="input input-sm mono" style="width:220px;" data-uset-str="${esc(d.key)}" value="${esc(String(val ?? ''))}">`;
      }

      return `<div class="uset-row">
        <div class="uset-meta">
          <div class="uset-title-line">
            <span class="uset-title">${esc(d.label || d.key)}</span>
            <span class="uset-key">${esc(d.key)}</span>
            <span class="pill-neutral" style="font-size:10px;">${esc(d.scope)}</span>
            ${src === 'env' ? '<span class="pill-neutral" style="font-size:10px;">env</span>' : ''}
            ${isModified ? '<span class="pill-warn" style="font-size:10px;">Modified</span>' : ''}
            ${isDirty ? '<span class="pill-ok" style="font-size:10px;">Unsaved</span>' : ''}
            ${d.requiresRestart ? '<span class="pill-danger" style="font-size:10px;">Restart Required</span>' : ''}
          </div>
          <div class="uset-desc">${esc(d.description || '')}${v.min !== undefined && v.max !== undefined ? ` <span class="mono" style="color:var(--text-4);">[${v.min}..${v.max}]</span>` : ''}</div>
          ${err ? `<div class="uset-err">${esc(err)}</div>` : ''}
        </div>
        <div class="uset-ctrl">
          ${isModified ? `<button class="btn btn-xs" data-uset-reset-key="${esc(d.key)}" title="Restore default">Restore</button>` : ''}
          ${ctrlHtml}
        </div>
      </div>`;
    }).join('');

    host.querySelectorAll('[data-uset-bool]').forEach(btn => {
      btn.onclick = () => {
        const k = btn.dataset.usetBool;
        setDraftVal(k, !currentSettingVal(k));
        renderUnifiedSettings();
      };
    });
    host.querySelectorAll('[data-uset-enum]').forEach(btn => {
      btn.onclick = () => {
        setDraftVal(btn.dataset.usetEnum, btn.dataset.usetOpt);
        renderUnifiedSettings();
      };
    });
    host.querySelectorAll('[data-uset-select]').forEach(sel => {
      sel.onchange = () => { setDraftVal(sel.dataset.usetSelect, sel.value); renderUnifiedSettings(); };
    });
    host.querySelectorAll('[data-uset-num]').forEach(inp => {
      inp.oninput = () => {
        const num = Number(inp.value);
        if (!Number.isNaN(num)) setDraftVal(inp.dataset.usetNum, num);
      };
    });
    host.querySelectorAll('[data-uset-str]').forEach(inp => {
      inp.oninput = () => setDraftVal(inp.dataset.usetStr, inp.value);
    });
    host.querySelectorAll('[data-uset-json]').forEach(ta => {
      ta.oninput = () => {
        try {
          const parsed = JSON.parse(ta.value);
          setDraftVal(ta.dataset.usetJson, parsed);
        } catch (_) {
          unifiedCfg.errors[ta.dataset.usetJson] = 'Invalid JSON syntax';
        }
      };
    });
    host.querySelectorAll('[data-uset-reveal]').forEach(btn => {
      btn.onclick = () => {
        const k = btn.dataset.usetReveal;
        unifiedCfg.revealedSecrets[k] = !unifiedCfg.revealedSecrets[k];
        renderUnifiedSettings();
      };
    });
    host.querySelectorAll('[data-uset-reset-key]').forEach(btn => {
      btn.onclick = async () => {
        const k = btn.dataset.usetResetKey;
        const r = await api('/api/settings/reset', { method: 'POST', body: JSON.stringify({ key: k }) });
        if (r.ok && r.data?.ok) { hydrateUnifiedSettings(r.data); toast(`Reset ${k} to default`, 'ok'); }
        else toast(r.data?.error || 'Reset failed', 'danger');
      };
    });
    updateUnifiedDirtyBar();
  }

  if ($('uset-search')) $('uset-search').oninput = (e) => { unifiedCfg.searchQuery = e.target.value; renderUnifiedSettings(); };
  if ($('uset-discard-btn')) $('uset-discard-btn').onclick = () => { unifiedCfg.draft = {}; unifiedCfg.errors = {}; renderUnifiedSettings(); toast('Changes discarded', 'ok'); };
  if ($('uset-save-btn')) $('uset-save-btn').onclick = async () => {
    const keys = Object.keys(unifiedCfg.draft);
    if (!keys.length) return;
    const r = await api('/api/settings', { method: 'PATCH', body: JSON.stringify({ values: unifiedCfg.draft }) });
    if (r.ok && r.data?.ok) {
      hydrateUnifiedSettings(r.data);
      const rk = r.data.restart_keys || [];
      toast(rk.length ? `Saved (${rk.length} startup setting(s) require restart)` : `Saved & hot-reloaded ${keys.length} setting(s)`, rk.length ? 'warn' : 'ok');
    } else {
      unifiedCfg.errors = (r.data && r.data.errors) ? r.data.errors : {};
      renderUnifiedSettings();
      toast(r.data?.error || 'Validation failed', 'danger');
    }
  };
  if ($('uset-reset-cat-btn')) $('uset-reset-cat-btn').onclick = async () => {
    const body = unifiedCfg.activeCategory === 'All' ? { all: true } : { category: unifiedCfg.activeCategory };
    const r = await api('/api/settings/reset', { method: 'POST', body: JSON.stringify(body) });
    if (r.ok && r.data?.ok) { hydrateUnifiedSettings(r.data); toast(`Reset ${unifiedCfg.activeCategory} to defaults`, 'ok'); }
    else toast(r.data?.error || 'Reset failed', 'danger');
  };
  (function initUnifiedSettingsWindowControls() {
    const card = $('unified-settings-card');
    const bodyWrap = $('uset-body-wrap');
    const collapseBtn = $('uset-collapse-btn');
    const maxBtn = $('uset-maximize-btn');
    const handle = $('uset-resize-handle');
    if (!card) return;
    if (collapseBtn) collapseBtn.onclick = () => {
      card.classList.remove('uset-expanded');
      if (maxBtn) maxBtn.textContent = 'Expand';
      const collapsed = card.classList.toggle('uset-collapsed');
      collapseBtn.textContent = collapsed ? 'Show' : 'Collapse';
    };
    if (maxBtn) maxBtn.onclick = () => {
      card.classList.remove('uset-collapsed');
      if (collapseBtn) collapseBtn.textContent = 'Collapse';
      const expanded = card.classList.toggle('uset-expanded');
      maxBtn.textContent = expanded ? 'Restore' : 'Expand';
      if (bodyWrap && expanded) bodyWrap.style.maxHeight = '';
    };
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && card.classList.contains('uset-expanded')) {
        card.classList.remove('uset-expanded');
        if (maxBtn) maxBtn.textContent = 'Expand';
      }
    });
    if (handle && bodyWrap) {
      let dragging = false, startY = 0, startH = 0;
      handle.addEventListener('pointerdown', (e) => {
        if (card.classList.contains('uset-expanded') || card.classList.contains('uset-collapsed')) return;
        dragging = true;
        startY = e.clientY;
        startH = bodyWrap.getBoundingClientRect().height;
        handle.setPointerCapture?.(e.pointerId);
      });
      window.addEventListener('pointermove', (e) => {
        if (!dragging) return;
        const nextH = Math.max(180, Math.min(window.innerHeight - 180, startH + (e.clientY - startY)));
        bodyWrap.style.maxHeight = nextH + 'px';
      });
      window.addEventListener('pointerup', () => { dragging = false; });
    }
  })();
  if ($('uset-export-btn')) $('uset-export-btn').onclick = async () => {
    const r = await api('/api/settings/export');
    if (!r.ok) return toast('Export failed', 'danger');
    const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'mast-operation-mesh-config.json'; a.click();
    URL.revokeObjectURL(url);
    toast('Exported non-secret configuration JSON', 'ok');
  };
  if ($('uset-import-btn')) $('uset-import-btn').onclick = () => $('uset-import-file')?.click();
  if ($('uset-import-file')) $('uset-import-file').onchange = async (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f) return;
    try {
      const parsed = JSON.parse(await f.text());
      const r = await api('/api/settings/import', { method: 'POST', body: JSON.stringify(parsed) });
      if (r.ok && r.data?.ok) { hydrateUnifiedSettings(r.data); toast('Imported configuration JSON', 'ok'); }
      else toast(r.data?.error || 'Import validation failed', 'danger');
    } catch (_) { toast('Invalid JSON file', 'danger'); }
  };
  if ($('uset-restart-btn')) $('uset-restart-btn').onclick = async () => {
    const r = await api('/api/settings/restart', { method: 'POST', body: '{}' });
    if (r.ok && r.data?.ok) toast(r.data.message || 'Master restarting...', 'warn');
    else toast(r.data?.error || 'Restart failed', 'danger');
  };

  (function initWireframeRail() {
    const shell = $('app-shell');
    const toggleBtn = $('rail-toggle-btn');
    const starSvg = $('brand-star-svg');
    const sidebar = $('main-sidebar');
    if (!shell || !toggleBtn || !sidebar) return;

    let portal = $('rail-flyout-portal');
    if (!portal) {
      portal = document.createElement('div');
      portal.id = 'rail-flyout-portal';
      document.body.appendChild(portal);
    }
    let openFlyoutGroup = null;

    function closeFlyouts() {
      openFlyoutGroup = null;
      portal.classList.remove('open');
      portal.innerHTML = '';
      sidebar.querySelectorAll('.rail-group.flyout-open').forEach(g => g.classList.remove('flyout-open'));
    }

    function openFlyoutFor(grp, trig) {
      const sub = grp.querySelector('.rail-sublist');
      if (!sub) return;
      const groupName = trig.querySelector('.rail-group-full')?.textContent || trig.title || '';
      portal.innerHTML = `<div class="flyout-title">${esc(groupName)}</div>`;
      sub.querySelectorAll('.nav-item[data-view]').forEach(origBtn => {
        const clone = origBtn.cloneNode(true);
        clone.removeAttribute('id');
        clone.querySelectorAll('[id]').forEach(el => el.removeAttribute('id'));
        clone.addEventListener('click', (ev) => {
          ev.stopPropagation();
          origBtn.click();
          closeFlyouts();
        });
        portal.appendChild(clone);
      });
      portal.classList.add('open');
      openFlyoutGroup = grp;
      grp.classList.add('flyout-open');
      const r = trig.getBoundingClientRect();
      const sRect = sidebar.getBoundingClientRect();
      const top = Math.max(12, Math.min(r.top, window.innerHeight - portal.offsetHeight - 12));
      portal.style.top = top + 'px';
      portal.style.left = (sRect.right + 8) + 'px';
    }

    function syncActiveGroupHighlight() {
      sidebar.querySelectorAll('.rail-group').forEach(g => {
        const trig = g.querySelector('.rail-group-trigger');
        if (!trig) return;
        const hasAct = !!g.querySelector('.nav-item.active') || trig.classList.contains('active');
        trig.classList.toggle('has-active', hasAct);
      });
    }

    function toggleRail() {
      closeFlyouts();
      const willExpand = !shell.classList.contains('rail-expanded');
      shell.classList.toggle('rail-expanded', willExpand);
      if (starSvg) {
        starSvg.classList.remove('morph-expand', 'morph-collapse');
        void starSvg.offsetWidth;
        starSvg.classList.add(willExpand ? 'morph-expand' : 'morph-collapse');
      }
      setTimeout(repositionAllThumbs, 430);
    }

    toggleBtn.addEventListener('click', toggleRail);
    toggleBtn.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleRail(); }
    });

    sidebar.querySelectorAll('.rail-group-trigger[data-rail-trigger]').forEach(trig => {
      trig.addEventListener('click', (e) => {
        e.stopPropagation();
        const grp = trig.closest('.rail-group');
        if (!grp) return;
        if (shell.classList.contains('rail-expanded')) {
          grp.classList.toggle('open');
        } else {
          if (openFlyoutGroup === grp) {
            closeFlyouts();
          } else {
            closeFlyouts();
            openFlyoutFor(grp, trig);
          }
        }
      });
    });
    sidebar.addEventListener('transitionend', (e) => {
      if (e.propertyName === 'width') repositionAllThumbs();
    });

    sidebar.querySelectorAll('.nav-item[data-view]').forEach(item => {
      item.addEventListener('click', () => {
        closeFlyouts();
        requestAnimationFrame(syncActiveGroupHighlight);
      });
    });

    document.addEventListener('click', (e) => {
      if (!sidebar.contains(e.target) && !portal.contains(e.target)) closeFlyouts();
    });
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && openFlyoutGroup) closeFlyouts();
    });

    const syncFleetDot = () => {
      const dot = $('rail-fleet-dot');
      if (!dot) return;
      const anyActive = ['nav-approvals-badge', 'nav-alerts-badge', 'nav-tickets-badge'].some(id => {
        const el = $(id);
        return el && Number(el.getAttribute('data-value') || el.textContent || '0') > 0;
      });
      dot.classList.toggle('show', anyActive);
    };
    const mo = new MutationObserver(() => { syncActiveGroupHighlight(); syncFleetDot(); });
    mo.observe(sidebar, { subtree: true, attributes: true, attributeFilter: ['class', 'data-value'] });
    syncActiveGroupHighlight();
    syncFleetDot();
  })();

  /* ==================== RMM PARITY MODULE (DOCS, VAULT, REPORTS, INSPECTOR, HEALTH TABLE) ==================== */
  (function initRmmParityModule() {
    const rmmExt = {
      meta: {},
      tenants: { organizations: [], clients: [], sites: [], groups: [], node_tenants: {} },
      alerts: [],
      tickets: [],
      jobs: [],
      docs: [],
      vault: [],
      fleetInv: { software_items: [], av_posture: [], hardware_nodes: [], patch_nodes: [] },
      backupRuns: [],
      backupJobs: [],
      auditEntries: [],
      patchMatrix: [],
      orgScope: 'all',
      healthFilter: 'all',
      osFilter: 'all',
      layout: localStorage.getItem('mast_dash_layout') || 'cards',
      cols: (() => {
        try {
          const saved = JSON.parse(localStorage.getItem('mast_dev_cols') || 'null');
          if (Array.isArray(saved) && saved.length) return saved;
        } catch (_) {}
        return ['hostname', 'status', 'health', 'org', 'os', 'ip', 'cpu', 'ram', 'disk', 'alerts', 'maint'];
      })(),
      inspectorNode: '',
      inspectorTab: 'overview',
      vaultTimer: null,
      customRows: [],
      customCols: [],
      lastReportRows: [],
      lastReportHeaders: [],
      lastReportName: 'report'
    };

    const ALL_DEV_COLS = [
      { id: 'hostname', label: 'Hostname' },
      { id: 'status', label: 'Status' },
      { id: 'health', label: 'Health' },
      { id: 'org', label: 'Organization' },
      { id: 'os', label: 'OS' },
      { id: 'role', label: 'Role' },
      { id: 'ip', label: 'IP Address' },
      { id: 'cpu', label: 'CPU %' },
      { id: 'ram', label: 'RAM %' },
      { id: 'disk', label: 'Disk %' },
      { id: 'temp', label: 'Temp C' },
      { id: 'gpu', label: 'GPU' },
      { id: 'patches', label: 'Pending Patches' },
      { id: 'alerts', label: 'Open Alerts' },
      { id: 'maint', label: 'Maintenance' },
      { id: 'asset_tag', label: 'Asset Tag' },
      { id: 'serial', label: 'Serial Number' },
      { id: 'last_seen', label: 'Last Seen' }
    ];

    function csvEscape(v) {
      let s = (v === null || v === undefined) ? '' : String(v);
      if (/^[\t\r]/.test(s) || /^[ \t\r\n]*[=+\-@]/.test(s)) {
        s = "'" + s;
      }
      return /[",\r\n]/.test(s) ? ('"' + s.replace(/"/g, '""') + '"') : s;
    }

    function exportCsvFile(filename, headers, rows) {
      const lines = [headers.map(csvEscape).join(',')];
      (rows || []).forEach(r => lines.push(r.map(csvEscape).join(',')));
      const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 250);
    }

    function fmtIsoShort(s) {
      if (!s) return '-';
      return String(s).replace('T', ' ').replace('Z', '').slice(0, 19);
    }

    function nodeOrgInfo(nodeId) {
      const nt = (rmmExt.tenants.node_tenants || {})[nodeId];
      if (!nt) return { orgId: 0, orgName: 'Unassigned', clientName: '-', siteName: '-', groupName: '-' };
      const grp = (rmmExt.tenants.groups || []).find(g => g.id === nt.group_id);
      const site = grp ? (rmmExt.tenants.sites || []).find(s => s.id === grp.site_id) : null;
      const cli = site ? (rmmExt.tenants.clients || []).find(c => c.id === site.client_id)
        : (rmmExt.tenants.clients || []).find(c => c.id === nt.client_id);
      const org = cli ? (rmmExt.tenants.organizations || []).find(o => o.id === cli.org_id) : null;
      return {
        orgId: org ? org.id : (cli ? cli.org_id : 0),
        orgName: org ? org.name : (cli ? cli.name : 'Default'),
        clientName: cli ? cli.name : '-',
        siteName: site ? site.name : '-',
        groupName: grp ? grp.name : '-'
      };
    }

    function nodeOpenAlerts(nodeId) {
      return (rmmExt.alerts || []).filter(a => a.node_id === nodeId && a.status === 'open');
    }

    function nodePendingPatches(nodeId) {
      const p = (rmmExt.fleetInv.patch_nodes || []).find(x => x.node_id === nodeId);
      if (!p || !p.data) return 0;
      const d = p.data;
      if (typeof d.pending_count === 'number') return d.pending_count;
      if (Array.isArray(d.updates)) return d.updates.length;
      if (Array.isArray(d.pending)) return d.pending.length;
      return 0;
    }

    function classifyHealth(n) {
      const meta = rmmExt.meta[n.node_id] || {};
      if (meta.in_maintenance) return 'maintenance';
      if (!n.online) return 'offline';
      const oa = nodeOpenAlerts(n.node_id);
      if (oa.some(a => a.severity === 'critical')) return 'unhealthy';
      const cpu = Number(n.cpu_percent) || 0;
      const ram = (Number(n.ram_total_gb) > 0) ? (100 * Number(n.ram_used_gb || 0) / Number(n.ram_total_gb)) : 0;
      const disk = (Number(n.disk_total_gb) > 0) ? (100 * Number(n.disk_used_gb || 0) / Number(n.disk_total_gb)) : 0;
      if (cpu >= 92 || ram >= 92 || disk >= 92) return 'unhealthy';
      if (oa.length > 0 || cpu >= 80 || ram >= 80 || disk >= 80 || nodePendingPatches(n.node_id) > 0) return 'attention';
      return 'healthy';
    }

    function healthBadgeHtml(h) {
      const map = {
        healthy: ['ok', 'Healthy'],
        attention: ['warn', 'Attention'],
        unhealthy: ['danger', 'Unhealthy'],
        offline: ['muted', 'Offline'],
        maintenance: ['info', 'Maintenance']
      };
      const [cls, lbl] = map[h] || ['muted', 'Unknown'];
      return `<span class="health-chip" style="padding:2px 8px;font-size:11px;cursor:default;"><span class="health-chip-dot ${cls}"></span>${lbl}</span>`;
    }

    function computeTicketSla(t) {
      if (!t || t.status === 'resolved' || t.status === 'closed') return { cls: 'ok', label: 'Closed' };
      const targetHrs = { critical: 1, high: 4, medium: 24, low: 72 }[String(t.priority || 'medium').toLowerCase()] || 24;
      const createdMs = Date.parse(t.created_at || '');
      if (!Number.isFinite(createdMs)) return { cls: 'ok', label: `${targetHrs}h SLA` };
      const remMin = Math.round(((createdMs + targetHrs * 3600000) - Date.now()) / 60000);
      if (remMin < 0) {
        const hrs = Math.abs(remMin) >= 60 ? `${Math.floor(Math.abs(remMin) / 60)}h` : `${Math.abs(remMin)}m`;
        return { cls: 'danger', label: `Breached ${hrs}` };
      }
      const hrs = remMin >= 60 ? `${Math.floor(remMin / 60)}h ${remMin % 60}m` : `${remMin}m`;
      return { cls: remMin <= 60 ? 'warn' : 'ok', label: `${hrs} left` };
    }

    async function refreshParityContext() {
      if (!state.csrf && !document.cookie) return;
      try {
        const [metaR, tenR, alR, tkR, jobR, docR, invR] = await Promise.all([
          api('/api/rmm/node-meta'),
          api('/api/rmm/tenants'),
          api('/api/rmm/alerts?limit=200'),
          api('/api/rmm/tickets?limit=200'),
          api('/api/rmm/jobs'),
          api('/api/rmm/docs'),
          api('/api/rmm/inventory/fleet')
        ]);
        if (metaR.ok && metaR.data) rmmExt.meta = metaR.data.meta || {};
        if (tenR.ok && tenR.data) rmmExt.tenants = tenR.data;
        if (alR.ok && alR.data) rmmExt.alerts = alR.data.alerts || [];
        if (tkR.ok && tkR.data) rmmExt.tickets = tkR.data.tickets || [];
        if (jobR.ok && jobR.data) rmmExt.jobs = jobR.data.jobs || [];
        if (docR.ok && docR.data) rmmExt.docs = docR.data.docs || [];
        if (invR.ok && invR.data) rmmExt.fleetInv = invR.data;
        populateOrgScopeSelects();
        renderParityDashboard();
        enhanceTicketQueue();
      } catch (_) {}
    }

    function populateOrgScopeSelects() {
      const orgs = rmmExt.tenants.organizations || [];
      ['dash-org-scope', 'rep-org-scope'].forEach(id => {
        const sel = $(id);
        if (!sel) return;
        const cur = sel.value || 'all';
        sel.innerHTML = `<option value="all">${id === 'dash-org-scope' ? 'All Organizations (System)' : 'All Organizations'}</option>` +
          orgs.map(o => `<option value="${o.id}">${esc(o.name)}</option>`).join('');
        sel.value = [...sel.options].some(o => o.value === cur) ? cur : 'all';
      });
    }

    function getFilteredDashNodes() {
      const q = (state.dashSearch || '').trim().toLowerCase();
      return (state.nodes || []).filter(n => {
        const oi = nodeOrgInfo(n.node_id);
        if (rmmExt.orgScope !== 'all' && String(oi.orgId) !== String(rmmExt.orgScope)) return false;
        const osLow = (n.os || '').toLowerCase();
        if (rmmExt.osFilter !== 'all' && !osLow.includes(rmmExt.osFilter)) return false;
        const h = classifyHealth(n);
        if (rmmExt.healthFilter !== 'all' && h !== rmmExt.healthFilter) return false;
        if (state.dashFilter === 'online' && !n.online) return false;
        if (state.dashFilter === 'offline' && n.online) return false;
        if (q) {
          const hay = [n.hostname, n.node_id, n.ip, n.role, n.os, oi.orgName].join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    }

    function renderColPicker() {
      const host = $('dash-cols-picker');
      if (!host) return;
      host.innerHTML = ALL_DEV_COLS.map(c =>
        `<label><input type="checkbox" data-dev-col="${c.id}"${rmmExt.cols.includes(c.id) ? ' checked' : ''} style="accent-color:var(--cream);"> ${esc(c.label)}</label>`
      ).join('');
      host.querySelectorAll('input[data-dev-col]').forEach(inp => {
        inp.onchange = () => {
          const id = inp.dataset.devCol;
          if (inp.checked && !rmmExt.cols.includes(id)) rmmExt.cols.push(id);
          if (!inp.checked) rmmExt.cols = rmmExt.cols.filter(x => x !== id);
          if (!rmmExt.cols.length) rmmExt.cols = ['hostname', 'status'];
          localStorage.setItem('mast_dev_cols', JSON.stringify(rmmExt.cols));
          renderParityDashboard();
        };
      });
    }

    function devCellVal(n, colId) {
      const oi = nodeOrgInfo(n.node_id);
      const meta = rmmExt.meta[n.node_id] || {};
      const ramPct = (Number(n.ram_total_gb) > 0) ? Math.round(100 * Number(n.ram_used_gb || 0) / Number(n.ram_total_gb)) : 0;
      const diskPct = (Number(n.disk_total_gb) > 0) ? Math.round(100 * Number(n.disk_used_gb || 0) / Number(n.disk_total_gb)) : 0;
      const oa = nodeOpenAlerts(n.node_id).length;
      switch (colId) {
        case 'hostname': return n.hostname || n.node_id;
        case 'status': return n.online ? 'Online' : 'Offline';
        case 'health': return classifyHealth(n);
        case 'org': return oi.orgName;
        case 'os': return n.os || '-';
        case 'role': return n.role || 'node';
        case 'ip': return n.ip || '-';
        case 'cpu': return n.online ? `${Math.round(Number(n.cpu_percent) || 0)}%` : '-';
        case 'ram': return n.online ? `${ramPct}%` : '-';
        case 'disk': return n.online ? `${diskPct}%` : '-';
        case 'temp': return (Number(n.cpu_temp_c) > 0) ? `${Math.round(n.cpu_temp_c)}°C` : '-';
        case 'gpu': return n.gpu_name || (Array.isArray(n.gpus) && n.gpus[0] ? n.gpus[0].name : '-');
        case 'patches': return nodePendingPatches(n.node_id);
        case 'alerts': return oa;
        case 'maint': return meta.in_maintenance ? 'Active' : '-';
        case 'asset_tag': return meta.asset_tag || '-';
        case 'serial': return meta.serial_number || '-';
        case 'last_seen': return fmtIsoShort(n.last_seen || '');
        default: return '-';
      }
    }

    function renderParityDashboard() {
      const scopedNodes = (state.nodes || []).filter(n => {
        if (rmmExt.orgScope === 'all') return true;
        return String(nodeOrgInfo(n.node_id).orgId) === String(rmmExt.orgScope);
      });
      const counts = { all: scopedNodes.length, healthy: 0, attention: 0, unhealthy: 0, offline: 0, maintenance: 0 };
      scopedNodes.forEach(n => { counts[classifyHealth(n)] = (counts[classifyHealth(n)] || 0) + 1; });
      if ($('hc-all')) $('hc-all').textContent = counts.all;
      if ($('hc-healthy')) $('hc-healthy').textContent = counts.healthy;
      if ($('hc-attention')) $('hc-attention').textContent = counts.attention;
      if ($('hc-unhealthy')) $('hc-unhealthy').textContent = counts.unhealthy;
      if ($('hc-offline')) $('hc-offline').textContent = counts.offline;
      if ($('hc-maint')) $('hc-maint').textContent = counts.maintenance;

      const openTk = (rmmExt.tickets || []).filter(t => t.status === 'open' || t.status === 'in_progress').length;
      const openDocs = (rmmExt.docs || []).filter(d => d.kind === 'checklist' && ((d.checklist_total || 0) > (d.checklist_done || 0))).length;
      const activeJobs = (rmmExt.jobs || []).filter(j => j.enabled).length;
      if ($('hc-tickets')) $('hc-tickets').textContent = openTk;
      if ($('hc-docs')) $('hc-docs').textContent = openDocs;
      if ($('hc-jobs')) $('hc-jobs').textContent = activeJobs;

      document.querySelectorAll('#dash-health-strip [data-health-filter]').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.healthFilter === rmmExt.healthFilter);
      });

      const orgStrip = $('dash-orgs-strip');
      if (orgStrip) {
        const orgs = rmmExt.tenants.organizations || [];
        if (rmmExt.orgScope === 'all' && orgs.length > 0) {
          orgStrip.classList.remove('hidden');
          orgStrip.innerHTML = orgs.map(o => {
            const onodes = (state.nodes || []).filter(n => nodeOrgInfo(n.node_id).orgId === o.id);
            const bad = onodes.filter(n => classifyHealth(n) === 'unhealthy' || classifyHealth(n) === 'offline').length;
            const warn = onodes.filter(n => classifyHealth(n) === 'attention').length;
            const dot = bad > 0 ? 'danger' : (warn > 0 ? 'warn' : 'ok');
            return `<button type="button" class="org-pill-card" data-org-jump="${o.id}">
              <span class="health-chip-dot ${dot}"></span>
              <strong>${esc(o.name)}</strong>
              <span class="mono" style="font-size:11.5px;color:var(--text-3);">${onodes.length} dev · ${bad} issue</span>
            </button>`;
          }).join('');
          orgStrip.querySelectorAll('[data-org-jump]').forEach(b => {
            b.onclick = () => {
              rmmExt.orgScope = b.dataset.orgJump;
              if ($('dash-org-scope')) $('dash-org-scope').value = rmmExt.orgScope;
              renderParityDashboard();
            };
          });
        } else {
          orgStrip.classList.add('hidden');
        }
      }

      const cardsHost = $('dashboard-nodes');
      const tableHost = $('dashboard-table-host');
      document.querySelectorAll('#dash-layout-seg [data-layout]').forEach(b => {
        b.setAttribute('aria-pressed', b.dataset.layout === rmmExt.layout ? 'true' : 'false');
      });
      if (cardsHost && tableHost) {
        if (rmmExt.layout === 'table') {
          cardsHost.classList.add('hidden');
          tableHost.classList.remove('hidden');
          const rows = getFilteredDashNodes();
          const cols = ALL_DEV_COLS.filter(c => rmmExt.cols.includes(c.id));
          tableHost.innerHTML = `<table class="data-table">
            <thead><tr>${cols.map(c => `<th>${esc(c.label)}</th>`).join('')}<th style="text-align:right;">Actions</th></tr></thead>
            <tbody>${rows.length ? rows.map(n => `<tr>
              ${cols.map(c => {
                if (c.id === 'hostname') return `<td><button type="button" class="dev-table-name" data-inspect-node="${esc(n.node_id)}">${esc(devCellVal(n, c.id))}</button></td>`;
                if (c.id === 'health') return `<td>${healthBadgeHtml(classifyHealth(n))}</td>`;
                return `<td class="${['ip','cpu','ram','disk','temp','patches','alerts','asset_tag','serial','last_seen'].includes(c.id) ? 'mono' : ''}">${esc(devCellVal(n, c.id))}</td>`;
              }).join('')}
              <td style="text-align:right;white-space:nowrap;">
                <button type="button" class="btn btn-xs" data-inspect-node="${esc(n.node_id)}">Inspect</button>
              </td>
            </tr>`).join('') : `<tr><td colspan="${cols.length + 1}" style="color:var(--text-3);text-align:center;padding:24px;">No matching devices.</td></tr>`}</tbody>
          </table>`;
          tableHost.querySelectorAll('[data-inspect-node]').forEach(btn => {
            btn.onclick = () => openDeviceInspector(btn.dataset.inspectNode);
          });
        } else {
          tableHost.classList.add('hidden');
          cardsHost.classList.remove('hidden');
          cardsHost.querySelectorAll('.node-card').forEach(card => {
            const nid = card.dataset.nodeId || '';
            if (!nid) return;
            const actions = card.querySelector('.node-actions');
            if (actions && !actions.querySelector('[data-inspect-node]')) {
              const btn = document.createElement('button');
              btn.type = 'button';
              btn.className = 'btn btn-xs';
              btn.dataset.inspectNode = nid;
              btn.textContent = 'Inspect';
              btn.onclick = (ev) => { ev.stopPropagation(); openDeviceInspector(nid); };
              actions.appendChild(btn);
            }
            const oi = nodeOrgInfo(nid);
            const hideByScope = rmmExt.orgScope !== 'all' && String(oi.orgId) !== String(rmmExt.orgScope);
            const nodeObj = (state.nodes || []).find(x => x.node_id === nid);
            const hideByHealth = nodeObj && rmmExt.healthFilter !== 'all' && classifyHealth(nodeObj) !== rmmExt.healthFilter;
            const hideByOs = nodeObj && rmmExt.osFilter !== 'all' && !(nodeObj.os || '').toLowerCase().includes(rmmExt.osFilter);
            card.style.display = (hideByScope || hideByHealth || hideByOs) ? 'none' : '';
          });
        }
      }
    }

    if ($('dash-org-scope')) $('dash-org-scope').onchange = (e) => { rmmExt.orgScope = e.target.value; renderParityDashboard(); };
    if ($('dash-os-filter')) $('dash-os-filter').onchange = (e) => { rmmExt.osFilter = e.target.value; renderParityDashboard(); };
    document.querySelectorAll('#dash-health-strip [data-health-filter]').forEach(btn => {
      btn.onclick = () => { rmmExt.healthFilter = btn.dataset.healthFilter; renderParityDashboard(); };
    });
    if ($('hc-jump-tickets')) $('hc-jump-tickets').onclick = () => switchView('rmm-tickets');
    if ($('hc-jump-docs')) $('hc-jump-docs').onclick = () => switchView('rmm-docs');
    if ($('hc-jump-jobs')) $('hc-jump-jobs').onclick = () => switchView('rmm-auto');
    document.querySelectorAll('#dash-layout-seg [data-layout]').forEach(btn => {
      btn.onclick = () => {
        rmmExt.layout = btn.dataset.layout;
        localStorage.setItem('mast_dash_layout', rmmExt.layout);
        renderParityDashboard();
      };
    });
    if ($('dash-cols-btn') && $('dash-cols-menu')) {
      $('dash-cols-btn').onclick = (e) => {
        e.stopPropagation();
        renderColPicker();
        $('dash-cols-menu').classList.toggle('hidden');
      };
      document.addEventListener('click', (e) => {
        if (!$('dash-cols-menu').contains(e.target) && e.target !== $('dash-cols-btn')) $('dash-cols-menu').classList.add('hidden');
      });
    }
    if ($('dash-export-csv')) {
      $('dash-export-csv').onclick = () => {
        const rows = getFilteredDashNodes();
        const cols = ALL_DEV_COLS.filter(c => rmmExt.cols.includes(c.id));
        exportCsvFile('mast-devices.csv', cols.map(c => c.label), rows.map(n => cols.map(c => devCellVal(n, c.id))));
      };
    }
    if ($('dash-activity-csv')) {
      $('dash-activity-csv').onclick = async () => {
        const win = $('dash-activity-window') ? $('dash-activity-window').value : '7d';
        const days = win === '24h' ? 1 : (win === '30d' ? 30 : 7);
        const cutoff = Date.now() - days * 86400000;
        const r = await api('/api/rmm/audit?limit=500');
        const rows = ((r.ok && r.data && r.data.entries) || []).filter(e => {
          const ts = Date.parse(e.created_at || '');
          return !Number.isFinite(ts) || ts >= cutoff;
        });
        exportCsvFile(`mast-activity-${win}.csv`, ['Time', 'Actor', 'Role', 'Action', 'Target', 'Status'],
          rows.map(e => [e.created_at, e.actor, e.actor_role, e.action, e.target_node, e.status]));
      };
    }

    /* ---- Single-Device Inspector Modal ---- */
    async function openDeviceInspector(nodeId, initialTab) {
      if (!nodeId) return;
      rmmExt.inspectorNode = nodeId;
      rmmExt.inspectorTab = initialTab || 'overview';
      const bd = $('device-inspector-backdrop');
      if (bd) bd.classList.add('open');
      await refreshParityContext();
      renderDeviceInspector();
    }
    window.__mastOpenInspector = openDeviceInspector;
    window.__mastRefreshParity = refreshParityContext;
    window.__mastApplyAiActions = function(execList) {
      let didRmm = false;
      (execList || []).forEach(a => {
        if (!a || !a.ok) return;
        const act = String(a.action || '');
        if (act === 'webui.control') {
          let p = a.params || {};
          try {
            const parsed = JSON.parse(a.output || '{}');
            if (parsed && parsed.params) p = Object.assign({}, p, parsed.params);
          } catch (_) {}
          const cmd = p.command || '';
          if (cmd === 'navigate' && p.view && VIEW_TITLES[p.view]) switchView(p.view);
          else if (cmd === 'inspect_device' && (p.target_node_id || a.target_node_id)) openDeviceInspector(p.target_node_id || a.target_node_id, p.tab || 'overview');
          else if (cmd === 'set_theme' && (p.theme === 'dark' || p.theme === 'light')) {
            document.documentElement.setAttribute('data-theme', p.theme);
            localStorage.setItem('mast_theme', p.theme);
          } else if (cmd === 'sync_all' && $('global-sync-btn')) $('global-sync-btn').click();
          else if (cmd === 'open_add_node' && $('dash-add-node')) $('dash-add-node').click();
        } else if (act.startsWith('rmm.')) {
          didRmm = true;
          if (act.includes('ticket') && typeof loadTicketsView === 'function') loadTicketsView();
          if (act.includes('alert') && typeof loadRmmAlertsView === 'function') loadRmmAlertsView();
          if (act.includes('doc') && window.__mastLoadDocsView) window.__mastLoadDocsView();
          if (act.includes('settings') && typeof fetchSettings === 'function') fetchSettings();
        }
      });
      if (didRmm) refreshParityContext();
    };

    function closeDeviceInspector() {
      const bd = $('device-inspector-backdrop');
      if (bd) bd.classList.remove('open');
    }
    if ($('di-close-btn')) $('di-close-btn').onclick = closeDeviceInspector;
    if ($('device-inspector-backdrop')) {
      $('device-inspector-backdrop').onclick = (e) => { if (e.target === $('device-inspector-backdrop')) closeDeviceInspector(); };
    }
    document.querySelectorAll('#di-tabs [data-di-tab]').forEach(btn => {
      btn.onclick = () => {
        rmmExt.inspectorTab = btn.dataset.diTab;
        renderDeviceInspector();
      };
    });

    function renderDeviceInspector() {
      const nid = rmmExt.inspectorNode;
      const n = (state.nodes || []).find(x => x.node_id === nid) || { node_id: nid, hostname: nid, online: false };
      const meta = rmmExt.meta[nid] || { notes: '', asset_tag: '', serial_number: '', purchase_date: '', warranty_end: '', asset_status: 'active', custom_fields: {}, in_maintenance: false };
      const oi = nodeOrgInfo(nid);
      if ($('di-title')) $('di-title').textContent = n.hostname || nid;
      if ($('di-subtitle')) $('di-subtitle').textContent = `${nid} · ${n.ip || '-'} · ${oi.orgName} / ${oi.siteName}`;
      if ($('di-status-pill')) {
        $('di-status-pill').textContent = meta.in_maintenance ? 'Maintenance' : (n.online ? 'Online' : 'Offline');
        $('di-status-pill').className = meta.in_maintenance ? 'pill-warn' : (n.online ? 'pill-ok' : 'pill-neutral');
      }
      document.querySelectorAll('#di-tabs [data-di-tab]').forEach(b => b.classList.toggle('active-tab', b.dataset.diTab === rmmExt.inspectorTab));

      const body = $('di-body');
      if (!body) return;
      const t = rmmExt.inspectorTab;

      if (t === 'overview') {
        const ramPct = (Number(n.ram_total_gb) > 0) ? Math.round(100 * Number(n.ram_used_gb || 0) / Number(n.ram_total_gb)) : 0;
        const diskPct = (Number(n.disk_total_gb) > 0) ? Math.round(100 * Number(n.disk_used_gb || 0) / Number(n.disk_total_gb)) : 0;
        const oa = nodeOpenAlerts(nid);
        body.innerHTML = `
          <div class="inspector-grid">
            <div class="kv-flat"><div class="kv-flat-label">OS</div><div class="kv-flat-val">${esc(n.os || '-')}</div></div>
            <div class="kv-flat"><div class="kv-flat-label">Role</div><div class="kv-flat-val">${esc(n.role || 'node')}</div></div>
            <div class="kv-flat"><div class="kv-flat-label">CPU</div><div class="kv-flat-val mono">${n.online ? Math.round(Number(n.cpu_percent) || 0) + '%' : '-'}</div></div>
            <div class="kv-flat"><div class="kv-flat-label">RAM</div><div class="kv-flat-val mono">${n.online ? ramPct + '%' : '-'}</div></div>
            <div class="kv-flat"><div class="kv-flat-label">Disk</div><div class="kv-flat-val mono">${n.online ? diskPct + '%' : '-'}</div></div>
            <div class="kv-flat"><div class="kv-flat-label">Open Alerts</div><div class="kv-flat-val mono">${oa.length}</div></div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
            <button type="button" class="btn btn-sm" id="di-go-dt">Remote Desktop</button>
            <button type="button" class="btn btn-sm" id="di-go-con">Console</button>
            <button type="button" class="btn btn-sm" id="di-go-files">Files</button>
            <button type="button" class="btn btn-sm" id="di-act-patch">Scan Patches</button>
            <button type="button" class="btn btn-sm" id="di-act-av">Check AV / Threats</button>
          </div>
          <div class="rmm-grid-2">
            <div>
              <div class="overline" style="margin-bottom:6px;">Maintenance Window</div>
              <div style="font-size:12px;color:var(--text-3);margin-bottom:8px;">${meta.in_maintenance ? `Active until ${new Date((meta.maintenance_until_epoch || 0) * 1000).toLocaleString()} (${esc(meta.maintenance_reason || 'No reason')})` : 'Alerts active normally.'}</div>
              <input id="di-maint-reason" class="input input-sm" style="margin-bottom:8px;" placeholder="Reason (e.g. Firmware upgrade)" value="${esc(meta.maintenance_reason || '')}">
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button type="button" class="btn btn-sm" data-di-maint="60">1h</button>
                <button type="button" class="btn btn-sm" data-di-maint="240">4h</button>
                <button type="button" class="btn btn-sm" data-di-maint="1440">24h</button>
                <button type="button" class="btn btn-danger btn-sm" data-di-maint="0">End Maintenance</button>
              </div>
            </div>
            <div>
              <div class="overline" style="margin-bottom:6px;">Device Notes</div>
              <textarea id="di-notes" class="textarea" rows="3" placeholder="Operational notes, rack location, owner...">${esc(meta.notes || '')}</textarea>
              <button type="button" id="di-save-notes" class="btn btn-primary btn-sm" style="margin-top:6px;">Save Notes</button>
            </div>
          </div>`;
        $('di-go-dt').onclick = () => { closeDeviceInspector(); if ($('dt-node')) $('dt-node').value = nid; switchView('desktop'); };
        $('di-go-con').onclick = () => { closeDeviceInspector(); switchView('console'); };
        $('di-go-files').onclick = () => { closeDeviceInspector(); state.files.nodeId = nid; switchView('files'); };
        $('di-act-patch').onclick = async () => { await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'patch.scan', params: {} } }); toast('Patch scan dispatched', 'ok'); };
        $('di-act-av').onclick = async () => { await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'security.av_status', params: {} } }); toast('AV posture check dispatched', 'ok'); };
        body.querySelectorAll('[data-di-maint]').forEach(b => {
          b.onclick = async () => {
            const mins = Number(b.dataset.diMaint) || 0;
            const r = await api('/api/rmm/node-meta/maintenance', { method: 'POST', body: { node_id: nid, duration_minutes: mins, reason: $('di-maint-reason').value } });
            if (r.ok) { toast(mins > 0 ? `Maintenance enabled (${mins}m)` : 'Maintenance cleared', 'ok'); await refreshParityContext(); renderDeviceInspector(); }
            else toast((r.data && r.data.error) || 'Failed', 'err');
          };
        });
        $('di-save-notes').onclick = async () => {
          const r = await api('/api/rmm/node-meta/save', { method: 'POST', body: { node_id: nid, notes: $('di-notes').value } });
          if (r.ok) { toast('Notes saved', 'ok'); await refreshParityContext(); }
          else toast('Failed to save notes', 'err');
        };
      } else if (t === 'details') {
        const hw = (rmmExt.fleetInv.hardware_nodes || []).find(x => x.node_id === nid);
        body.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <span class="overline">Hardware, Network &amp; SMART Snapshot</span>
          <button type="button" class="btn btn-sm" id="di-hw-refresh">Collect Live</button>
        </div>
        <pre class="rmm-pre" style="max-height:420px;overflow:auto;">${esc(hw ? JSON.stringify(hw.data, null, 2) : 'No cached hardware snapshot. Click Collect Live.')}</pre>`;
        $('di-hw-refresh').onclick = async () => {
          await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'inventory.hardware', params: {} } });
          toast('Hardware scan dispatched', 'ok');
          setTimeout(async () => { await refreshParityContext(); renderDeviceInspector(); }, 2500);
        };
      } else if (t === 'patching') {
        const p = (rmmExt.fleetInv.patch_nodes || []).find(x => x.node_id === nid);
        body.innerHTML = `<div style="display:flex;gap:8px;margin-bottom:10px;">
          <button type="button" class="btn btn-primary btn-sm" id="di-p-scan">Scan Patches</button>
          <button type="button" class="btn btn-sm" id="di-p-inst">Install Critical</button>
        </div>
        <pre class="rmm-pre" style="max-height:420px;overflow:auto;">${esc(p ? JSON.stringify(p.data, null, 2) : 'No cached patch scan for this device.')}</pre>`;
        $('di-p-scan').onclick = async () => { await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'patch.scan', params: {} } }); toast('Patch scan dispatched', 'ok'); };
        $('di-p-inst').onclick = async () => { await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'patch.install', params: { critical_only: true } } }); toast('Patch install queued (Policy Gate)', 'ok'); };
      } else if (t === 'software') {
        const items = (rmmExt.fleetInv.software_items || []).filter(x => x.node_id === nid);
        body.innerHTML = `<div style="display:flex;gap:8px;margin-bottom:10px;align-items:center;">
          <input id="di-sw-q" class="input input-sm" style="max-width:260px;" placeholder="Filter installed software...">
          <button type="button" class="btn btn-sm" id="di-sw-scan">Collect Inventory</button>
          <span class="mono" style="font-size:12px;color:var(--text-3);margin-left:auto;">${items.length} packages</span>
        </div>
        <div class="table-scroll" style="max-height:380px;"><table class="data-table"><thead><tr><th>Name</th><th>Version</th><th>Publisher</th></tr></thead><tbody id="di-sw-tb"></tbody></table></div>`;
        const draw = () => {
          const q = ($('di-sw-q').value || '').toLowerCase();
          const f = items.filter(x => !q || (x.name || '').toLowerCase().includes(q) || (x.publisher || '').toLowerCase().includes(q));
          $('di-sw-tb').innerHTML = f.length ? f.slice(0, 300).map(x => `<tr><td>${esc(x.name)}</td><td class="mono">${esc(x.version)}</td><td>${esc(x.publisher)}</td></tr>`).join('')
            : '<tr><td colspan="3" style="text-align:center;color:var(--text-3);padding:18px;">No software inventory cached.</td></tr>';
        };
        $('di-sw-q').oninput = draw;
        $('di-sw-scan').onclick = async () => { await api('/api/node/action', { method: 'POST', body: { node_id: nid, action: 'inventory.software', params: {} } }); toast('Software inventory dispatched', 'ok'); };
        draw();
      } else if (t === 'asset') {
        body.innerHTML = `<div class="rmm-form-row" style="margin-bottom:10px;">
          <div><label class="field-label">Asset Tag</label><input id="di-a-tag" class="input input-sm mono" value="${esc(meta.asset_tag || '')}"></div>
          <div><label class="field-label">Serial Number</label><input id="di-a-ser" class="input input-sm mono" value="${esc(meta.serial_number || '')}"></div>
          <div><label class="field-label">Status</label><select id="di-a-stat" class="select select-sm">
            <option value="active"${meta.asset_status === 'active' ? ' selected' : ''}>Active</option>
            <option value="spare"${meta.asset_status === 'spare' ? ' selected' : ''}>Spare</option>
            <option value="retired"${meta.asset_status === 'retired' ? ' selected' : ''}>Retired</option>
          </select></div>
        </div>
        <div class="rmm-form-row" style="margin-bottom:10px;">
          <div><label class="field-label">Purchase Date</label><input id="di-a-buy" type="date" class="input input-sm" value="${esc(meta.purchase_date || '')}"></div>
          <div><label class="field-label">Warranty End</label><input id="di-a-war" type="date" class="input input-sm" value="${esc(meta.warranty_end || '')}"></div>
        </div>
        <label class="field-label">Custom Fields (JSON)</label>
        <textarea id="di-a-cf" class="textarea mono" rows="6">${esc(JSON.stringify(meta.custom_fields || {}, null, 2))}</textarea>
        <button type="button" id="di-a-save" class="btn btn-primary btn-sm" style="margin-top:10px;">Save Asset &amp; Custom Fields</button>`;
        $('di-a-save').onclick = async () => {
          let cf = {};
          try { cf = JSON.parse($('di-a-cf').value || '{}'); } catch (_) { toast('Invalid JSON in Custom Fields', 'err'); return; }
          const r = await api('/api/rmm/node-meta/save', {
            method: 'POST',
            body: {
              node_id: nid,
              asset_tag: $('di-a-tag').value,
              serial_number: $('di-a-ser').value,
              asset_status: $('di-a-stat').value,
              purchase_date: $('di-a-buy').value,
              warranty_end: $('di-a-war').value,
              custom_fields: cf
            }
          });
          if (r.ok) { toast('Asset fields saved', 'ok'); await refreshParityContext(); }
          else toast('Save failed', 'err');
        };
      } else if (t === 'backup') {
        body.innerHTML = '<div style="color:var(--text-3);padding:12px;">Loading backup jobs &amp; snapshots...</div>';
        Promise.all([api('/api/rmm/backups/jobs'), api('/api/rmm/backups/runs?limit=100')]).then(([jr, rr]) => {
          const jobs = ((jr.ok && jr.data && jr.data.jobs) || []).filter(j => j.node_id === nid);
          const runs = ((rr.ok && rr.data && rr.data.runs) || []).filter(x => x.node_id === nid);
          body.innerHTML = `<div class="overline" style="margin-bottom:8px;">Backup Jobs (${jobs.length})</div>
            <table class="data-table" style="margin-bottom:14px;"><thead><tr><th>Job</th><th>Schedule</th><th>Last Status</th></tr></thead>
            <tbody>${jobs.length ? jobs.map(j => `<tr><td>${esc(j.name)}</td><td class="mono">${esc(j.schedule_expr)}</td><td>${esc(j.last_status || '-')}</td></tr>`).join('') : '<tr><td colspan="3" style="color:var(--text-3);">No backup jobs assigned.</td></tr>'}</tbody></table>
            <div class="overline" style="margin-bottom:8px;">Recent Snapshots (${runs.length})</div>
            <table class="data-table"><thead><tr><th>Snapshot</th><th>Status</th><th>SHA-256</th></tr></thead>
            <tbody>${runs.length ? runs.map(x => `<tr><td class="mono">${esc(x.snapshot_id)}</td><td>${esc(x.status)}</td><td class="mono">${esc((x.sha256 || '').slice(0, 16))}</td></tr>`).join('') : '<tr><td colspan="3" style="color:var(--text-3);">No snapshots recorded.</td></tr>'}</tbody></table>`;
        });
      } else if (t === 'tickets') {
        const tks = (rmmExt.tickets || []).filter(x => x.node_id === nid);
        body.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
          <span class="overline">Linked Tickets (${tks.length})</span>
          <button type="button" class="btn btn-primary btn-sm" id="di-tk-new">Open Tickets View</button>
        </div>
        <table class="data-table"><thead><tr><th>ID</th><th>Title</th><th>Priority</th><th>Status</th><th>SLA</th></tr></thead>
        <tbody>${tks.length ? tks.map(x => { const sla = computeTicketSla(x); return `<tr><td class="mono">#${x.id}</td><td>${esc(x.title)}</td><td>${esc(x.priority)}</td><td>${esc(x.status)}</td><td><span class="sla-badge ${sla.cls}">${sla.label}</span></td></tr>`; }).join('') : '<tr><td colspan="5" style="color:var(--text-3);">No tickets linked to this device.</td></tr>'}</tbody></table>`;
        $('di-tk-new').onclick = () => { closeDeviceInspector(); switchView('rmm-tickets'); };
      } else if (t === 'activity') {
        body.innerHTML = `<div class="overline" style="margin-bottom:6px;">Assignment</div>
          <div style="font-size:13px;color:var(--text-2);margin-bottom:12px;">Org: <strong>${esc(oi.orgName)}</strong> · Client: <strong>${esc(oi.clientName)}</strong> · Site: <strong>${esc(oi.siteName)}</strong> · Group: <strong>${esc(oi.groupName)}</strong></div>
          <div class="overline" style="margin-bottom:6px;">Recent Events</div>
          <div id="di-ev-host" style="color:var(--text-3);">Loading events...</div>`;
        api('/api/rmm/events?limit=80&node_id=' + encodeURIComponent(nid)).then(r => {
          const evs = (r.ok && r.data && r.data.events) || [];
          const h = $('di-ev-host');
          if (!h) return;
          h.innerHTML = `<table class="data-table"><thead><tr><th>Time</th><th>Severity</th><th>Event</th></tr></thead>
            <tbody>${evs.length ? evs.map(e => `<tr><td class="mono">${esc(fmtIsoShort(e.created_at))}</td><td>${esc(e.severity)}</td><td>${esc(e.title)}</td></tr>`).join('') : '<tr><td colspan="3" style="color:var(--text-3);">No events found.</td></tr>'}</tbody></table>`;
        });
      }
    }

    /* ---- Patch Subtabs: Fleet Software Inventory & Threats/AV Posture ---- */
    async function loadFleetInventoryView() {
      const r = await api('/api/rmm/inventory/fleet');
      if (r.ok && r.data) rmmExt.fleetInv = r.data;
      const swSel = $('inv-sw-node');
      if (swSel) {
        const nodes = [...new Set((rmmExt.fleetInv.software_items || []).map(x => x.node_id))].sort();
        const cur = swSel.value || 'all';
        swSel.innerHTML = '<option value="all">All Nodes</option>' + nodes.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('');
        swSel.value = [...swSel.options].some(o => o.value === cur) ? cur : 'all';
      }
      renderSoftwareInventory();
      renderThreatsAvPosture();
    }

    function renderSoftwareInventory() {
      const tb = $('inv-sw-tbody');
      if (!tb) return;
      const q = ($('inv-sw-search') ? $('inv-sw-search').value : '').toLowerCase();
      const nf = ($('inv-sw-node') ? $('inv-sw-node').value : 'all');
      const rows = (rmmExt.fleetInv.software_items || []).filter(x => {
        if (nf !== 'all' && x.node_id !== nf) return false;
        if (q && ![x.name, x.publisher, x.version, x.node_id].join(' ').toLowerCase().includes(q)) return false;
        return true;
      });
      if ($('inv-sw-count')) $('inv-sw-count').textContent = `${rows.length} entries`;
      tb.innerHTML = rows.length ? rows.slice(0, 500).map(x =>
        `<tr><td>${esc(x.name)}</td><td class="mono">${esc(x.version)}</td><td>${esc(x.publisher)}</td><td class="mono">${esc(x.node_id)}</td><td>${esc(x.source || '-')}</td><td class="mono">${esc(fmtIsoShort(x.collected_at))}</td></tr>`
      ).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--text-3);padding:24px;">No software inventory snapshots yet. Run "Software Inventory" from Patch Compliance.</td></tr>';
    }

    function renderThreatsAvPosture() {
      const tb = $('inv-av-tbody');
      if (!tb) return;
      const rows = rmmExt.fleetInv.av_posture || [];
      tb.innerHTML = rows.length ? rows.map(r => {
        const d = r.data || {};
        const engine = d.product || d.engine || d.antivirus || 'OS Security';
        const rt = d.realtime_enabled !== undefined ? (d.realtime_enabled ? 'Enabled' : 'Disabled') : (d.status || '-');
        const sig = d.signature_updated || d.definitions_date || d.signature_version || '-';
        const threats = Array.isArray(d.threats) ? d.threats.length : (d.active_threats || d.threat_count || 0);
        return `<tr><td class="mono">${esc(r.node_id)}</td><td>${esc(engine)}</td><td>${esc(rt)}</td><td class="mono">${esc(sig)}</td><td><span class="sla-badge ${threats > 0 ? 'danger' : 'ok'}">${threats > 0 ? threats + ' threat(s)' : 'Clean'}</span></td><td class="mono">${esc(fmtIsoShort(r.collected_at))}</td></tr>`;
      }).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--text-3);padding:24px;">No AV / EDR posture snapshots yet. Run "AV / EDR Posture" from Patch Compliance.</td></tr>';
    }

    document.querySelectorAll('#rmm-patch-subtabs [data-patch-tab]').forEach(btn => {
      btn.onclick = () => {
        const tab = btn.dataset.patchTab;
        document.querySelectorAll('#rmm-patch-subtabs [data-patch-tab]').forEach(b => b.classList.toggle('active-tab', b === btn));
        ['patches', 'software', 'threats'].forEach(k => {
          const p = $('rmm-patch-panel-' + k);
          if (p) p.classList.toggle('active', k === tab);
        });
        if (tab === 'software' || tab === 'threats') loadFleetInventoryView();
      };
    });
    if ($('inv-sw-search')) $('inv-sw-search').oninput = renderSoftwareInventory;
    if ($('inv-sw-node')) $('inv-sw-node').onchange = renderSoftwareInventory;
    if ($('inv-sw-refresh')) $('inv-sw-refresh').onclick = loadFleetInventoryView;
    if ($('inv-av-refresh')) $('inv-av-refresh').onclick = loadFleetInventoryView;
    if ($('inv-sw-csv')) $('inv-sw-csv').onclick = () => exportCsvFile('mast-software-inventory.csv', ['Software', 'Version', 'Publisher', 'Node', 'Source', 'Collected'], (rmmExt.fleetInv.software_items || []).map(x => [x.name, x.version, x.publisher, x.node_id, x.source, x.collected_at]));
    if ($('inv-av-csv')) $('inv-av-csv').onclick = () => exportCsvFile('mast-av-threats.csv', ['Node', 'Collected', 'Data'], (rmmExt.fleetInv.av_posture || []).map(x => [x.node_id, x.collected_at, JSON.stringify(x.data || {})]));

    /* ---- Ticket SLA Badges, Unassigned Filter & CSV Export ---- */
    function enhanceTicketQueue() {
      const host = $('tk-list-host');
      if (!host) return;
      const onlyUnassigned = !!($('tk-filter-unassigned') && $('tk-filter-unassigned').checked);
      host.querySelectorAll('[data-ticket-id]').forEach(row => {
        const tid = Number(row.dataset.ticketId || 0);
        const t = (rmmExt.tickets || []).find(x => x.id === tid);
        if (!t) return;
        if (onlyUnassigned && t.assignee && String(t.assignee).trim() !== '') {
          row.style.display = 'none';
        } else {
          row.style.display = '';
        }
        if (!row.querySelector('.sla-badge')) {
          const sla = computeTicketSla(t);
          const span = document.createElement('span');
          span.className = 'sla-badge ' + sla.cls;
          span.style.marginLeft = '6px';
          span.textContent = sla.label;
          row.appendChild(span);
        }
      });
    }
    if ($('tk-filter-unassigned')) $('tk-filter-unassigned').onchange = enhanceTicketQueue;
    if ($('tk-export-csv')) {
      $('tk-export-csv').onclick = () => {
        exportCsvFile('mast-tickets.csv', ['ID', 'Title', 'Node', 'Priority', 'Status', 'Assignee', 'SLA', 'Created'],
          (rmmExt.tickets || []).map(t => [t.id, t.title, t.node_id, t.priority, t.status, t.assignee || '', computeTicketSla(t).label, t.created_at]));
      };
    }

    /* ---- Audit Chain Timeframe / Category Filter & CSV Export ---- */
    async function loadFilteredAuditCsv() {
      const win = $('rmm-audit-window') ? $('rmm-audit-window').value : '90d';
      const cat = $('rmm-audit-cat') ? $('rmm-audit-cat').value : 'all';
      const days = win === '24h' ? 1 : (win === '7d' ? 7 : (win === '30d' ? 30 : 90));
      const cutoff = Date.now() - days * 86400000;
      const r = await api('/api/rmm/audit?limit=1000');
      const rows = ((r.ok && r.data && r.data.entries) || []).filter(e => {
        const ts = Date.parse(e.created_at || '');
        if (Number.isFinite(ts) && ts < cutoff) return false;
        const a = String(e.action || '').toLowerCase();
        if (cat === 'auth') return a.includes('auth') || a.includes('login') || a.includes('user') || a.includes('key');
        if (cat === 'action') return a.includes('action') || a.includes('shell') || a.includes('power');
        if (cat === 'policy') return a.includes('policy') || a.includes('settings') || a.includes('tenant');
        if (cat === 'patch') return a.includes('patch') || a.includes('software');
        if (cat === 'maintenance') return a.includes('maintenance');
        if (cat === 'vault') return a.includes('docs') || a.includes('vault');
        return true;
      });
      return rows;
    }
    if ($('rmm-audit-csv')) {
      $('rmm-audit-csv').onclick = async () => {
        const rows = await loadFilteredAuditCsv();
        exportCsvFile('mast-audit-chain.csv', ['Seq', 'Time', 'Actor', 'Role', 'Action', 'Target', 'Status', 'Hash'],
          rows.map(e => [e.id, e.created_at, e.actor, e.actor_role, e.action, e.target_node, e.status, e.entry_hash]));
      };
    }

    /* ---- Documentation, Checklists & TOTP Vault View ---- */
    async function loadDocsView() {
      const r = await api('/api/rmm/docs');
      if (r.ok && r.data) rmmExt.docs = r.data.docs || [];
      renderDocsKb();
      renderDocsChecklists();
      populateNodeSelect($('vault-ed-node'), '', true);
      await loadVaultItems(0);
    }
    window.__mastLoadDocsView = loadDocsView;

    function renderDocsKb() {
      const host = $('docs-kb-list');
      if (!host) return;
      const q = ($('docs-kb-search') ? $('docs-kb-search').value : '').toLowerCase();
      const kf = ($('docs-kb-kind-filter') ? $('docs-kb-kind-filter').value : 'all');
      const items = (rmmExt.docs || []).filter(d => {
        if (d.kind === 'checklist') return false;
        if (kf !== 'all' && d.kind !== kf) return false;
        if (q && ![d.title, d.category, d.content_md].join(' ').toLowerCase().includes(q)) return false;
        return true;
      });
      host.innerHTML = items.length ? items.map(d =>
        `<div style="padding:10px 14px;border-bottom:1px solid var(--border);cursor:pointer;" data-doc-pick="${d.id}">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
            <strong style="font-size:13.5px;">${esc(d.title)}</strong>
            <span class="pill-neutral" style="font-size:10px;">${esc(d.kind)}</span>
          </div>
          <div style="font-size:11.5px;color:var(--text-3);margin-top:2px;">${esc(d.category)} · ${esc(fmtIsoShort(d.updated_at))}</div>
        </div>`
      ).join('') : '<div style="padding:20px;color:var(--text-3);text-align:center;">No documents yet. Click + New Doc to create one.</div>';
      host.querySelectorAll('[data-doc-pick]').forEach(el => {
        el.onclick = () => {
          const d = (rmmExt.docs || []).find(x => x.id === Number(el.dataset.docPick));
          if (!d) return;
          $('docs-ed-id').value = d.id;
          $('docs-ed-title').value = d.title || '';
          $('docs-ed-kind').value = d.kind || 'article';
          $('docs-ed-cat').value = d.category || 'General';
          $('docs-ed-content').value = d.content_md || '';
          $('docs-ed-delete').classList.remove('hidden');
        };
      });
    }

    function renderDocsChecklists() {
      const host = $('docs-chk-host');
      if (!host) return;
      const lists = (rmmExt.docs || []).filter(d => d.kind === 'checklist');
      const today = new Date().toISOString().slice(0, 10);
      host.innerHTML = lists.length ? lists.map(d => {
        const items = Array.isArray(d.checklist) ? d.checklist : [];
        const total = items.length;
        const done = items.filter(i => i.done).length;
        const pct = total ? Math.round((done / total) * 100) : 0;
        return `<div class="card" data-chk-doc="${d.id}">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
            <div>
              <strong>${esc(d.title)}</strong>
              <span style="font-size:11.5px;color:var(--text-3);margin-left:8px;">${done}/${total} (${pct}%)${d.checklist_overdue > 0 ? ` · <span style="color:#e5533d;">${d.checklist_overdue} overdue</span>` : ''}</span>
            </div>
            <button type="button" class="btn btn-xs btn-danger" data-chk-del="${d.id}">Delete</button>
          </div>
          <div class="chk-progress-bar"><div class="chk-progress-fill" style="width:${pct}%;"></div></div>
          <div style="margin-top:10px;">
            ${items.map((it, idx) => {
              const over = !it.done && it.due_at && it.due_at.slice(0, 10) < today;
              return `<div class="chk-item-row${over ? ' overdue' : ''}">
                <input type="checkbox" data-chk-toggle="${idx}"${it.done ? ' checked' : ''} style="accent-color:var(--cream);">
                <span style="flex:1;${it.done ? 'text-decoration:line-through;color:var(--text-3);' : ''}">${esc(it.text)}</span>
                ${it.due_at ? `<span class="mono" style="font-size:11px;color:${over ? '#e5533d' : 'var(--text-3)'};">${esc(it.due_at)}</span>` : ''}
              </div>`;
            }).join('')}
          </div>
          <div style="display:flex;gap:6px;margin-top:10px;">
            <input class="input input-sm" data-chk-add-text placeholder="Add checklist step...">
            <input type="date" class="input input-sm" style="width:140px;" data-chk-add-due>
            <button type="button" class="btn btn-sm" data-chk-add-btn="${d.id}">Add</button>
          </div>
        </div>`;
      }).join('') : '<div class="card" style="color:var(--text-3);">No checklists yet. Click + New Checklist to create one.</div>';

      host.querySelectorAll('[data-chk-del]').forEach(btn => {
        btn.onclick = async () => {
          await api('/api/rmm/docs/delete', { method: 'POST', body: { id: Number(btn.dataset.chkDel) } });
          await loadDocsView();
        };
      });
      host.querySelectorAll('[data-chk-doc]').forEach(card => {
        const did = Number(card.dataset.chkDoc);
        card.querySelectorAll('[data-chk-toggle]').forEach(cb => {
          cb.onchange = async () => {
            const d = (rmmExt.docs || []).find(x => x.id === did);
            if (!d) return;
            const arr = (d.checklist || []).map((it, i) => i === Number(cb.dataset.chkToggle) ? Object.assign({}, it, { done: cb.checked }) : it);
            await api('/api/rmm/docs/save', { method: 'POST', body: { id: d.id, org_id: d.org_id, kind: 'checklist', title: d.title, category: d.category, content_md: d.content_md, checklist: arr } });
            await loadDocsView();
          };
        });
        const addBtn = card.querySelector('[data-chk-add-btn]');
        if (addBtn) addBtn.onclick = async () => {
          const d = (rmmExt.docs || []).find(x => x.id === did);
          const txt = card.querySelector('[data-chk-add-text]').value.trim();
          const due = card.querySelector('[data-chk-add-due]').value;
          if (!d || !txt) return;
          const arr = (d.checklist || []).concat([{ text: txt, done: false, due_at: due }]);
          await api('/api/rmm/docs/save', { method: 'POST', body: { id: d.id, org_id: d.org_id, kind: 'checklist', title: d.title, category: d.category, content_md: d.content_md, checklist: arr } });
          await loadDocsView();
        };
      });
    }

    async function loadVaultItems(revealId) {
      const url = revealId > 0 ? `/api/rmm/vault?reveal_id=${revealId}` : '/api/rmm/vault';
      const r = await api(url);
      const tb = $('vault-tbody');
      if (!r.ok) {
        if (tb) tb.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-3);padding:20px;">${esc((r.data && r.data.error) || 'Admin or Technician role required')}</td></tr>`;
        return;
      }
      rmmExt.vault = (r.data && r.data.items) || [];
      renderVaultTable(revealId);
    }

    function renderVaultTable(revealId) {
      const tb = $('vault-tbody');
      if (!tb) return;
      const q = ($('vault-search') ? $('vault-search').value : '').toLowerCase();
      const rows = (rmmExt.vault || []).filter(v => !q || [v.title, v.username, v.node_id, v.notes].join(' ').toLowerCase().includes(q));
      tb.innerHTML = rows.length ? rows.map(v => {
        const revealed = revealId > 0 && v.id === revealId;
        const totpHtml = v.has_totp
          ? `<span class="totp-box"><span>${esc(v.totp_code || '------')}</span><span class="totp-rem">${v.totp_remaining_sec || 0}s</span></span> <button type="button" class="btn btn-xs" data-v-copy-totp="${esc(v.totp_code || '')}">Copy</button>`
          : '<span style="color:var(--text-3);">-</span>';
        return `<tr>
          <td><strong>${esc(v.title)}</strong>${v.notes ? `<div style="font-size:11px;color:var(--text-3);">${esc(v.notes)}</div>` : ''}</td>
          <td class="mono">${esc(v.node_id || '-')}</td>
          <td class="mono">${esc(v.username || '-')}</td>
          <td class="mono">${esc(v.secret || '-')} ${v.has_secret ? `<button type="button" class="btn btn-xs" data-v-reveal="${v.id}">${revealed ? 'Hide' : 'Reveal'}</button>` : ''}</td>
          <td>${totpHtml}</td>
          <td style="text-align:right;white-space:nowrap;">
            <button type="button" class="btn btn-xs" data-v-edit="${v.id}">Edit</button>
            <button type="button" class="btn btn-xs btn-danger" data-v-del="${v.id}">Delete</button>
          </td>
        </tr>`;
      }).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--text-3);padding:20px;">Vault is empty.</td></tr>';

      tb.querySelectorAll('[data-v-reveal]').forEach(b => {
        b.onclick = () => {
          const vid = Number(b.dataset.vReveal);
          loadVaultItems(revealId === vid ? 0 : vid);
        };
      });
      tb.querySelectorAll('[data-v-copy-totp]').forEach(b => {
        b.onclick = () => {
          navigator.clipboard?.writeText(b.dataset.vCopyTotp || '');
          toast('TOTP copied', 'ok');
        };
      });
      tb.querySelectorAll('[data-v-edit]').forEach(b => {
        b.onclick = () => {
          const v = (rmmExt.vault || []).find(x => x.id === Number(b.dataset.vEdit));
          if (!v) return;
          $('vault-ed-id').value = v.id;
          $('vault-ed-title').value = v.title || '';
          $('vault-ed-user').value = v.username || '';
          $('vault-ed-node').value = v.node_id || '';
          $('vault-ed-notes').value = v.notes || '';
          $('vault-ed-secret').value = '';
          $('vault-ed-totp').value = '';
        };
      });
      tb.querySelectorAll('[data-v-del]').forEach(b => {
        b.onclick = async () => {
          await api('/api/rmm/vault/delete', { method: 'POST', body: { id: Number(b.dataset.vDel) } });
          await loadVaultItems(0);
        };
      });
    }

    document.querySelectorAll('#rmm-docs-tabs [data-docs-tab]').forEach(btn => {
      btn.onclick = () => {
        const tab = btn.dataset.docsTab;
        document.querySelectorAll('#rmm-docs-tabs [data-docs-tab]').forEach(b => b.classList.toggle('active-tab', b === btn));
        ['kb', 'checklists', 'vault'].forEach(k => {
          const p = $('rmm-docs-panel-' + k);
          if (p) p.classList.toggle('active', k === tab);
        });
        if (rmmExt.vaultTimer) { clearInterval(rmmExt.vaultTimer); rmmExt.vaultTimer = null; }
        if (tab === 'vault') {
          loadVaultItems(0);
          rmmExt.vaultTimer = setInterval(() => {
            if (state.activeView === 'rmm-docs') loadVaultItems(0);
            else { clearInterval(rmmExt.vaultTimer); rmmExt.vaultTimer = null; }
          }, 5000);
        }
      };
    });
    if ($('docs-kb-search')) $('docs-kb-search').oninput = renderDocsKb;
    if ($('docs-kb-kind-filter')) $('docs-kb-kind-filter').onchange = renderDocsKb;
    if ($('docs-kb-refresh')) $('docs-kb-refresh').onclick = loadDocsView;
    if ($('docs-chk-refresh')) $('docs-chk-refresh').onclick = loadDocsView;
    if ($('vault-search')) $('vault-search').oninput = () => renderVaultTable(0);
    if ($('vault-refresh')) $('vault-refresh').onclick = () => loadVaultItems(0);
    if ($('docs-kb-new')) $('docs-kb-new').onclick = () => {
      $('docs-ed-id').value = '0';
      $('docs-ed-title').value = '';
      $('docs-ed-kind').value = 'article';
      $('docs-ed-cat').value = 'General';
      $('docs-ed-content').value = '';
      $('docs-ed-delete').classList.add('hidden');
    };
    if ($('docs-ed-save')) $('docs-ed-save').onclick = async () => {
      const title = $('docs-ed-title').value.trim();
      if (!title) { toast('Title required', 'err'); return; }
      const r = await api('/api/rmm/docs/save', {
        method: 'POST',
        body: { id: Number($('docs-ed-id').value || 0), org_id: 1, kind: $('docs-ed-kind').value, title, category: $('docs-ed-cat').value.trim() || 'General', content_md: $('docs-ed-content').value }
      });
      if (r.ok) { toast('Document saved', 'ok'); $('docs-ed-id').value = r.data.id || 0; $('docs-ed-delete').classList.remove('hidden'); await loadDocsView(); }
      else toast((r.data && r.data.error) || 'Failed', 'err');
    };
    if ($('docs-ed-delete')) $('docs-ed-delete').onclick = async () => {
      const id = Number($('docs-ed-id').value || 0);
      if (!id) return;
      await api('/api/rmm/docs/delete', { method: 'POST', body: { id } });
      $('docs-kb-new').click();
      await loadDocsView();
    };
    if ($('docs-chk-new')) $('docs-chk-new').onclick = async () => {
      const title = prompt('New checklist title:', 'Server Onboarding Checklist');
      if (!title || !title.trim()) return;
      await api('/api/rmm/docs/save', { method: 'POST', body: { org_id: 1, kind: 'checklist', title: title.trim(), category: 'Operations', checklist: [{ text: 'Verify mTLS enrollment', done: false, due_at: '' }] } });
      await loadDocsView();
    };
    if ($('vault-ed-clear')) $('vault-ed-clear').onclick = () => {
      ['vault-ed-id','vault-ed-title','vault-ed-user','vault-ed-secret','vault-ed-totp','vault-ed-notes'].forEach(id => { $(id).value = id === 'vault-ed-id' ? '0' : ''; });
    };
    if ($('vault-ed-save')) $('vault-ed-save').onclick = async () => {
      const title = $('vault-ed-title').value.trim();
      if (!title) { toast('Title required', 'err'); return; }
      const r = await api('/api/rmm/vault/save', {
        method: 'POST',
        body: {
          id: Number($('vault-ed-id').value || 0),
          org_id: 1,
          node_id: $('vault-ed-node').value || '',
          title,
          username: $('vault-ed-user').value.trim(),
          secret: $('vault-ed-secret').value,
          totp_secret: $('vault-ed-totp').value.trim(),
          notes: $('vault-ed-notes').value.trim()
        }
      });
      if (r.ok) { toast('Vault entry saved', 'ok'); $('vault-ed-clear').click(); await loadVaultItems(0); }
      else toast((r.data && r.data.error) || 'Failed', 'err');
    };

    /* ---- Reports & Custom Data Table Builder ---- */
    async function loadReportsView() {
      await refreshParityContext();
      const [br, ar, pr] = await Promise.all([
        api('/api/rmm/backups/runs?limit=200'),
        api('/api/rmm/audit?limit=500'),
        api('/api/rmm/patches/summary')
      ]);
      rmmExt.backupRuns = (br.ok && br.data && br.data.runs) || [];
      rmmExt.auditEntries = (ar.ok && ar.data && ar.data.entries) || [];
      rmmExt.patchMatrix = (pr.ok && pr.data && (pr.data.nodes || pr.data.matrix)) || [];
      renderSummaryReport();
    }
    window.__mastLoadReportsView = loadReportsView;

    function renderSummaryReport() {
      const sheet = $('rep-summary-sheet');
      if (!sheet) return;
      const tpl = ($('rep-template') ? $('rep-template').value : 'executive');
      const scope = ($('rep-org-scope') ? $('rep-org-scope').value : 'all');
      const nodes = (state.nodes || []).filter(n => scope === 'all' || String(nodeOrgInfo(n.node_id).orgId) === String(scope));
      const scopedIds = new Set(nodes.map(n => n.node_id));
      const inScopeNode = (nid) => scope === 'all' || (nid && scopedIds.has(nid));
      const online = nodes.filter(n => n.online).length;
      const healthy = nodes.filter(n => classifyHealth(n) === 'healthy').length;
      const openAlerts = (rmmExt.alerts || []).filter(a => a.status === 'open' && inScopeNode(a.node_id)).length;
      const scopedTickets = (rmmExt.tickets || []).filter(t => inScopeNode(t.node_id));
      const openTk = scopedTickets.filter(t => t.status === 'open' || t.status === 'in_progress');
      const resolvedTk = scopedTickets.filter(t => t.status === 'resolved' || t.status === 'closed');
      const breachedTk = openTk.filter(t => computeTicketSla(t).cls === 'danger');
      const scopedBackups = (rmmExt.backupRuns || []).filter(r => inScopeNode(r.node_id));
      const okRuns = scopedBackups.filter(r => r.status === 'ok' || r.status === 'success').length;
      const generated = new Date().toLocaleString();

      let title = 'Executive Summary';
      let kpis = [];
      let headers = [];
      let rows = [];

      if (tpl === 'executive') {
        title = 'Executive Summary';
        kpis = [['Fleet Availability', `${online} / ${nodes.length}`], ['Healthy Score', `${nodes.length ? Math.round((healthy / nodes.length) * 100) : 0}%`], ['Open Alerts', openAlerts], ['Open Tickets', openTk.length]];
        headers = ['Hostname', 'Organization', 'Status', 'Health', 'CPU %', 'Open Alerts', 'Pending Patches'];
        rows = nodes.map(n => [n.hostname || n.node_id, nodeOrgInfo(n.node_id).orgName, n.online ? 'Online' : 'Offline', classifyHealth(n), Math.round(Number(n.cpu_percent) || 0), nodeOpenAlerts(n.node_id).length, nodePendingPatches(n.node_id)]);
      } else if (tpl === 'management') {
        title = 'Management Summary';
        kpis = [['Devices', nodes.length], ['Software Entries', (rmmExt.fleetInv.software_items || []).length], ['AV Scanned Nodes', (rmmExt.fleetInv.av_posture || []).length], ['Pending Patches', nodes.reduce((s, n) => s + nodePendingPatches(n.node_id), 0)]];
        headers = ['Hostname', 'OS', 'IP', 'CPU %', 'RAM %', 'Disk %', 'Asset Tag', 'Serial'];
        rows = nodes.map(n => {
          const m = rmmExt.meta[n.node_id] || {};
          return [n.hostname || n.node_id, n.os || '-', n.ip || '-', devCellVal(n, 'cpu'), devCellVal(n, 'ram'), devCellVal(n, 'disk'), m.asset_tag || '-', m.serial_number || '-'];
        });
      } else if (tpl === 'tickets') {
        title = 'Ticketing & SLA Summary';
        kpis = [['Open / Active', openTk.length], ['SLA Breached', breachedTk.length], ['Resolved / Closed', resolvedTk.length], ['Total Tickets', (rmmExt.tickets || []).length]];
        headers = ['ID', 'Title', 'Node', 'Priority', 'Status', 'Assignee', 'SLA'];
        rows = (rmmExt.tickets || []).map(t => ['#' + t.id, t.title, t.node_id || '-', t.priority, t.status, t.assignee || 'Unassigned', computeTicketSla(t).label]);
      } else {
        title = 'Backup Summary';
        kpis = [['Total Runs', (rmmExt.backupRuns || []).length], ['Verified OK', okRuns], ['Failed / Warn', (rmmExt.backupRuns || []).length - okRuns], ['Success Rate', `${(rmmExt.backupRuns || []).length ? Math.round((okRuns / rmmExt.backupRuns.length) * 100) : 0}%`]];
        headers = ['Snapshot', 'Job', 'Node', 'Status', 'Files', 'SHA-256', 'Ran At'];
        rows = (rmmExt.backupRuns || []).map(r => [r.snapshot_id, r.job_name, r.node_id, r.status, r.files_count, (r.sha256 || '').slice(0, 16), fmtIsoShort(r.ran_at)]);
      }

      rmmExt.lastReportName = `mast-${tpl}-report.csv`;
      rmmExt.lastReportHeaders = headers;
      rmmExt.lastReportRows = rows;

      sheet.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--border);padding-bottom:10px;">
          <div>
            <h3 style="font-size:18px;font-weight:600;margin:0;">Mast Operation Mesh — ${esc(title)}</h3>
            <div style="font-size:12px;color:var(--text-3);margin-top:3px;">Generated ${esc(generated)}</div>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-3);">V7.0.0 Self-Hosted</span>
        </div>
        <div class="report-kpi-row">${kpis.map(([k, v]) => `<div class="report-kpi-cell"><div class="kv-flat-label">${esc(k)}</div><div style="font-size:20px;font-weight:700;margin-top:3px;" class="mono">${esc(v)}</div></div>`).join('')}</div>
        <table class="data-table"><thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
        <tbody>${rows.length ? rows.map(r => `<tr>${r.map(v => `<td>${esc(v)}</td>`).join('')}</tr>`).join('') : `<tr><td colspan="${headers.length}" style="text-align:center;color:var(--text-3);padding:18px;">No data available for this report.</td></tr>`}</tbody></table>`;
    }

    function loadCustomDataset() {
      const ds = ($('rep-custom-ds') ? $('rep-custom-ds').value : 'devices');
      let rows = [];
      if (ds === 'devices') rows = (state.nodes || []).map(n => ({ hostname: n.hostname || n.node_id, status: n.online ? 'Online' : 'Offline', health: classifyHealth(n), org: nodeOrgInfo(n.node_id).orgName, os: n.os || '', ip: n.ip || '', cpu: devCellVal(n, 'cpu'), ram: devCellVal(n, 'ram'), disk: devCellVal(n, 'disk'), alerts: nodeOpenAlerts(n.node_id).length }));
      else if (ds === 'alerts') rows = (rmmExt.alerts || []).map(a => ({ id: a.id, severity: a.severity, node_id: a.node_id, title: a.title, status: a.status, updated_at: fmtIsoShort(a.updated_at) }));
      else if (ds === 'patches') rows = (rmmExt.patchMatrix || []).map(p => ({ node_id: p.node_id, online: p.online ? 'Yes' : 'No', compliant: p.compliant ? 'Yes' : 'No', critical: p.critical_count || 0, pending: p.pending_count || 0, last_scan: fmtIsoShort(p.last_scan) }));
      else if (ds === 'software') rows = (rmmExt.fleetInv.software_items || []).slice(0, 500).map(s => ({ node_id: s.node_id, name: s.name, version: s.version, publisher: s.publisher, source: s.source }));
      else if (ds === 'tickets') rows = (rmmExt.tickets || []).map(t => ({ id: t.id, title: t.title, node_id: t.node_id, priority: t.priority, status: t.status, assignee: t.assignee || '', sla: computeTicketSla(t).label }));
      else if (ds === 'backups') rows = (rmmExt.backupRuns || []).map(b => ({ snapshot_id: b.snapshot_id, job_name: b.job_name, node_id: b.node_id, status: b.status, bytes: b.bytes_backed_up, ran_at: fmtIsoShort(b.ran_at) }));
      else rows = (rmmExt.auditEntries || []).map(a => ({ id: a.id, created_at: fmtIsoShort(a.created_at), actor: a.actor, role: a.actor_role, action: a.action, target: a.target_node, status: a.status }));

      rmmExt.customRows = rows;
      rmmExt.customCols = rows.length ? Object.keys(rows[0]) : [];
      const colHost = $('rep-custom-cols');
      if (colHost) {
        colHost.innerHTML = rmmExt.customCols.map(c => `<label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;"><input type="checkbox" data-ccol="${esc(c)}" checked style="accent-color:var(--cream);"> ${esc(c)}</label>`).join('');
        colHost.querySelectorAll('input[data-ccol]').forEach(cb => { cb.onchange = renderCustomTable; });
      }
      renderCustomTable();
    }

    function renderCustomTable() {
      const host = $('rep-custom-table-host');
      if (!host) return;
      const activeCols = [...document.querySelectorAll('#rep-custom-cols input[data-ccol]:checked')].map(i => i.dataset.ccol);
      const cols = activeCols.length ? activeCols : rmmExt.customCols;
      host.innerHTML = cols.length ? `<table class="data-table"><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>
        <tbody>${rmmExt.customRows.map(r => `<tr>${cols.map(c => `<td>${esc(r[c] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table>`
        : '<div style="padding:20px;color:var(--text-3);text-align:center;">No rows in selected dataset.</div>';
    }

    document.querySelectorAll('#rmm-reports-tabs [data-rep-tab]').forEach(btn => {
      btn.onclick = () => {
        const tab = btn.dataset.repTab;
        document.querySelectorAll('#rmm-reports-tabs [data-rep-tab]').forEach(b => b.classList.toggle('active-tab', b === btn));
        ['summary', 'custom'].forEach(k => {
          const p = $('rmm-rep-panel-' + k);
          if (p) p.classList.toggle('active', k === tab);
        });
        if (tab === 'custom') loadCustomDataset();
      };
    });
    if ($('rep-generate-btn')) $('rep-generate-btn').onclick = renderSummaryReport;
    if ($('rep-template')) $('rep-template').onchange = renderSummaryReport;
    if ($('rep-org-scope')) $('rep-org-scope').onchange = renderSummaryReport;
    if ($('rep-print-btn')) $('rep-print-btn').onclick = () => window.print();
    if ($('rep-csv-btn')) $('rep-csv-btn').onclick = () => exportCsvFile(rmmExt.lastReportName, rmmExt.lastReportHeaders, rmmExt.lastReportRows);
    if ($('rep-custom-load')) $('rep-custom-load').onclick = loadCustomDataset;
    if ($('rep-custom-ds')) $('rep-custom-ds').onchange = loadCustomDataset;
    if ($('rep-custom-csv')) $('rep-custom-csv').onclick = () => {
      const cols = [...document.querySelectorAll('#rep-custom-cols input[data-ccol]:checked')].map(i => i.dataset.ccol);
      exportCsvFile(`mast-custom-${$('rep-custom-ds').value}.csv`, cols, rmmExt.customRows.map(r => cols.map(c => r[c] ?? '')));
    };

    const nodesEl = $('dashboard-nodes');
    if (nodesEl) {
      let pending = false;
      new MutationObserver(() => {
        if (pending || rmmExt.layout === 'table') return;
        pending = true;
        requestAnimationFrame(() => { pending = false; renderParityDashboard(); });
      }).observe(nodesEl, { childList: true });
    }
    const tkHost = $('tk-list-host');
    if (tkHost) {
      let pendingTk = false;
      new MutationObserver(() => {
        if (pendingTk) return;
        pendingTk = true;
        requestAnimationFrame(() => { pendingTk = false; enhanceTicketQueue(); });
      }).observe(tkHost, { childList: true });
    }

    setTimeout(refreshParityContext, 1200);
    setInterval(() => {
      if (state.activeView === 'dashboard' || state.activeView === 'rmm-tickets') refreshParityContext();
    }, 15000);
  })();

  (async function init() {
    try {
      const r = await api('/api/auth/status');
      state.passwordConfigured = !!(r.data && r.data.password_configured);
      state.isLocalClient = (r.data && r.data.is_local_client !== undefined) ? !!r.data.is_local_client : true;
      try {
        const os = await api('/api/auth/oidc/status');
        const btn = $('oidc-login-btn');
        if (btn && os.ok && os.data && os.data.enabled && os.data.callback_implemented) {
          btn.classList.remove('hidden');
        }
      } catch (_) {}
      if (r.ok && r.data.authenticated) {
        state.csrf = r.data.csrf_token || '';
        updateOperatorBadge(r.data.username, r.data.role);
        await bootstrapApp();
      } else {
        showLogin();
      }
    } catch (_) {
      showLogin();
    }
  })();
})();
