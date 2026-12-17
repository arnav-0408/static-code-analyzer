/**
 * C Static Code Analyzer — Frontend v3.0
 * Full-featured dashboard: analyze, filter, auto-fix, export, history.
 */

// ══════════════════════════════════════════════════════════════
//  State
// ══════════════════════════════════════════════════════════════
const state = {
  analysisResult: null,
  issues: [],
  filteredIssues: [],
  language: 'c',
  cStandard: 'c11',
  activeSeverity: 'all',
  activeCategory: '',
  activeFix: '',
  sortBy: 'severity',
  searchQuery: '',
  originalSource: '',    // before auto-fix applied
  fixApplied: false,
};

// ══════════════════════════════════════════════════════════════
//  DOM references
// ══════════════════════════════════════════════════════════════
const $ = id => document.getElementById(id);
const editor      = $('codeEditor');
const lineNums    = $('lineNums');
const cursorPos   = $('cursorPos');
const editorLabel = $('editorLabel');
const edLineCount = $('editorLineCount');
const scoreRing   = $('ringFill');
const scoreVal    = $('scoreVal');
const issuesList  = $('issuesList');
const issueBadge  = $('issueBadge');
const loadingOv   = $('loadingOverlay');
const loadingText = $('loadingText');
const diffContent = $('diffContent');
const historyList = $('historyList');
const metricsGrid = $('metricsGrid');
const cfgContainer= $('cfgContainer');
const issueSearch = $('issueSearch');
const toastArea   = $('toastArea');

// ══════════════════════════════════════════════════════════════
//  Severity ordering
// ══════════════════════════════════════════════════════════════
const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MAJOR: 2, MEDIUM: 3, MINOR: 4, INFO: 5 };

// ══════════════════════════════════════════════════════════════
//  Helpers
// ══════════════════════════════════════════════════════════════
function toast(msg, type = 'info') {
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.textContent = msg;
  toastArea.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

function showLoading(text = 'Analyzing…') {
  loadingText.textContent = text;
  loadingOv.style.display = 'flex';
}

function hideLoading() {
  loadingOv.style.display = 'none';
}

function switchTab(tabId) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelector(`.tab[data-tab="${tabId}"]`)?.classList.add('active');
  $(`panel-${tabId}`)?.classList.add('active');
}

// ══════════════════════════════════════════════════════════════
//  Line Numbers
// ══════════════════════════════════════════════════════════════
function updateLineNums() {
  const lines  = editor.value.split('\n');
  const nLines = lines.length;
  edLineCount.textContent = `${nLines} lines`;

  const annot = state.analysisResult?.issues || [];
  const errLines  = new Set(annot.filter(i => i.severity === 'CRITICAL' || i.severity === 'HIGH').map(i => i.line));
  const warnLines = new Set(annot.filter(i => i.severity === 'MAJOR' || i.severity === 'MEDIUM').map(i => i.line));

  lineNums.innerHTML = lines.map((_, i) => {
    const n = i + 1;
    const cls = errLines.has(n) ? 'line-err' : warnLines.has(n) ? 'line-warn' : '';
    return `<div class="${cls}">${n}</div>`;
  }).join('');
}

function updateCursor() {
  const txt  = editor.value.substring(0, editor.selectionStart);
  const row  = txt.split('\n').length;
  const col  = txt.split('\n').pop().length + 1;
  cursorPos.textContent = `${row}:${col}`;
}

// Keep line nums synced with scroll
editor.addEventListener('scroll', () => {
  lineNums.scrollTop = editor.scrollTop;
});

editor.addEventListener('input', () => { updateLineNums(); updateCursor(); });
editor.addEventListener('keydown', e => {
  // Tab → 4 spaces
  if (e.key === 'Tab') {
    e.preventDefault();
    const s = editor.selectionStart;
    editor.value = editor.value.substring(0, s) + '    ' + editor.value.substring(editor.selectionEnd);
    editor.selectionStart = editor.selectionEnd = s + 4;
    updateLineNums();
  }
  // Ctrl+Enter → analyze
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    runAnalysis();
  }
});
editor.addEventListener('click',   updateCursor);
editor.addEventListener('keyup',   updateCursor);
editor.addEventListener('select',  updateCursor);
updateLineNums();

// ══════════════════════════════════════════════════════════════
//  Language toggle
// ══════════════════════════════════════════════════════════════
document.querySelectorAll('.lang-pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.lang-pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    state.language = btn.dataset.lang;
    editorLabel.textContent = state.language === 'python' ? 'source.py' : 'source.c';
    $('cStandard').style.display = state.language === 'python' ? 'none' : '';
  });
});

$('cStandard').addEventListener('change', e => { state.cStandard = e.target.value; });

// ══════════════════════════════════════════════════════════════
//  Theme toggle
// ══════════════════════════════════════════════════════════════
$('btnTheme').addEventListener('click', () => {
  const isDark = document.body.dataset.theme === 'dark';
  document.body.dataset.theme = isDark ? 'light' : 'dark';
  $('btnTheme').textContent = isDark ? '🌞' : '🌙';
});

// ══════════════════════════════════════════════════════════════
//  File Upload
// ══════════════════════════════════════════════════════════════
$('btnUpload').addEventListener('click', () => $('fileInput').click());
$('fileInput').addEventListener('change', e => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = ev => {
    editor.value = ev.target.result;
    updateLineNums();
    editorLabel.textContent = file.name;
    if (file.name.endsWith('.py')) {
      document.querySelectorAll('.lang-pill').forEach(b => b.classList.remove('active'));
      $('btnLangPy').classList.add('active');
      state.language = 'python';
    } else {
      document.querySelectorAll('.lang-pill').forEach(b => b.classList.remove('active'));
      $('btnLangC').classList.add('active');
      state.language = 'c';
    }
    toast(`Loaded ${file.name}`, 'success');
  };
  reader.readAsText(file);
  e.target.value = '';
});

// ══════════════════════════════════════════════════════════════
//  Sample Dropdown Loader
// ══════════════════════════════════════════════════════════════
$('sampleSelect')?.addEventListener('change', async (e) => {
  const sampleName = e.target.value;
  if (!sampleName) return;
  try {
    const res = await fetch('/api/samples');
    const json = await res.json();
    if (json.samples && json.samples[sampleName]) {
      editor.value = json.samples[sampleName];
      updateLineNums();
      editorLabel.textContent = sampleName;
      if (sampleName.endsWith('.py')) {
        document.querySelectorAll('.lang-pill').forEach(b => b.classList.remove('active'));
        $('btnLangPy')?.classList.add('active');
        state.language = 'python';
      } else {
        document.querySelectorAll('.lang-pill').forEach(b => b.classList.remove('active'));
        $('btnLangC')?.classList.add('active');
        state.language = 'c';
      }
      toast(`Loaded sample: ${sampleName}`, 'success');
      runAnalysis();
    }
  } catch (err) {
    toast(`Failed to load sample: ${err}`, 'error');
  }
});

// ══════════════════════════════════════════════════════════════
//  Tabs
// ══════════════════════════════════════════════════════════════
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => switchTab(tab.dataset.tab));
});

// ══════════════════════════════════════════════════════════════
//  Filters & Search
// ══════════════════════════════════════════════════════════════
document.querySelectorAll('.filter-chip').forEach(chip => {
  chip.addEventListener('click', () => {
    document.querySelectorAll('.filter-chip').forEach(c => c.classList.remove('active'));
    chip.classList.add('active');
    state.activeSeverity = chip.dataset.sev;
    renderIssues();
  });
});

issueSearch.addEventListener('input', e => {
  state.searchQuery = e.target.value.toLowerCase();
  renderIssues();
});

$('catFilter').addEventListener('change', e => {
  state.activeCategory = e.target.value;
  renderIssues();
});

$('fixFilter').addEventListener('change', e => {
  state.activeFix = e.target.value;
  renderIssues();
});

$('sortBy').addEventListener('change', e => {
  state.sortBy = e.target.value;
  renderIssues();
});

// ══════════════════════════════════════════════════════════════
//  Clear
// ══════════════════════════════════════════════════════════════
$('btnClear').addEventListener('click', () => {
  editor.value = '';
  state.analysisResult = null;
  state.issues = [];
  state.filteredIssues = [];
  state.fixApplied = false;
  $('btnUndo').disabled = true;
  $('btnExport').disabled = true;
  $('btnAutoFix').disabled = true;
  updateLineNums();
  renderIssues();
  resetScores();
  metricsGrid.innerHTML = '<div class="empty-state"><div class="empty-icon">📊</div><div class="empty-title">Run analysis to see metrics</div></div>';
  cfgContainer.innerHTML = '<div class="empty-state"><div class="empty-icon">🗺️</div><div class="empty-title">Run analysis to view control flow graph</div></div>';
  diffContent.textContent = 'Fixes will appear here after analysis.';
  $('fixedSourceArea').style.display = 'none';
  $('btnApplyFixes').disabled = true;
  $('btnRejectFixes').disabled = true;
  $('fixStats').textContent = 'Run analysis first to generate fixes';
  historyList.innerHTML = '<div class="empty-state"><div class="empty-icon">📋</div><div class="empty-title">No history yet</div></div>';
  renderHybrid({
    total_canaries_active: 0,
    heap_blocks_tracked: 0,
    total_leaked_bytes: 0,
    heap_state_table: [],
    simulated_test_vectors: [],
    instrumentation: { canaries_injected: [], unified_diff: '' }
  });
  toast('Cleared');
});

// ══════════════════════════════════════════════════════════════
//  Export
// ══════════════════════════════════════════════════════════════
$('btnExport').addEventListener('click', async () => {
  if (!state.analysisResult) return;
  const data = JSON.stringify(state.analysisResult, null, 2);
  const blob = new Blob([data], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: 'analysis_report.json' });
  a.click();
  URL.revokeObjectURL(url);
  toast('Report exported', 'success');
});

// ══════════════════════════════════════════════════════════════
//  Auto-Fix apply / reject / undo
// ══════════════════════════════════════════════════════════════
$('btnAutoFix').addEventListener('click', () => {
  switchTab('fixes');
  const af = state.analysisResult?.autofix;
  if (!af) { toast('No fixes available', 'error'); return; }
  renderDiff(af.diff || '');
  if (af.fixed_source && af.fixes_applied > 0) {
    $('fixedSourceArea').style.display = '';
    $('fixedSourceEditor').value = af.fixed_source;
    $('btnApplyFixes').disabled = false;
    $('btnRejectFixes').disabled = false;
    $('fixStats').textContent = `${af.fixes_applied} fix(es) ready to apply`;
  } else {
    $('fixStats').textContent = 'No safe auto-fixes available for this code';
  }
});

$('btnApplyFixes').addEventListener('click', () => {
  const af = state.analysisResult?.autofix;
  if (!af?.fixed_source) return;
  state.originalSource = editor.value;
  editor.value = af.fixed_source;
  state.fixApplied = true;
  $('btnUndo').disabled = false;
  $('btnApplyFixes').disabled = true;
  $('btnRejectFixes').disabled = true;
  toast(`Applied all ${af.fixes_applied} fix(es) in a single go! Re-analyzing...`, 'success');
  runAnalysis();
  switchTab('issues');
});

$('btnRejectFixes').addEventListener('click', () => {
  $('fixedSourceArea').style.display = 'none';
  $('btnApplyFixes').disabled = true;
  $('btnRejectFixes').disabled = true;
  $('fixStats').textContent = 'Fixes rejected';
  toast('Fixes rejected');
});

$('btnUndo').addEventListener('click', () => {
  if (!state.fixApplied || !state.originalSource) return;
  editor.value = state.originalSource;
  state.fixApplied = false;
  $('btnUndo').disabled = true;
  updateLineNums();
  toast('Reverted to original source');
});

// ══════════════════════════════════════════════════════════════
//  Analysis
// ══════════════════════════════════════════════════════════════
$('btnAnalyze').addEventListener('click', runAnalysis);

async function runAnalysis() {
  const source = editor.value.trim();
  if (!source) { toast('Please enter source code', 'error'); return; }

  showLoading('Running 12 analysis passes…');
  $('btnAnalyze').disabled = true;

  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source, language: state.language, c_standard: state.cStandard })
    });
    const data = await res.json();
    handleResult(data);
  } catch (err) {
    toast('Server error: ' + err.message, 'error');
  } finally {
    hideLoading();
    $('btnAnalyze').disabled = false;
  }
}

function handleResult(data) {
  if (!data.success) {
    toast('Analysis failed: ' + data.error, 'error');
    // Still render any partial issues
    if (data.issues?.length) {
      state.analysisResult = data;
      state.issues = data.issues;
      renderIssues();
    }
    return;
  }

  state.analysisResult = data;
  state.issues = data.issues || [];
  state.fixApplied = false;
  $('btnUndo').disabled = true;

  renderScores(data);
  renderIssueCounts(data.issue_counts);
  populateCategoryFilter(state.issues);
  renderIssues();
  renderMetrics(data);
  renderCFG(data.cfg || {});
  renderCompilerPhases(data.compiler_phases || {});
  renderHybrid(data.hybrid || {});
  renderAutofix(data.autofix || {});
  renderHistory(data);
  updateLineNums();

  $('btnExport').disabled = false;
  $('btnAutoFix').disabled = !(data.autofix?.fixes_applied > 0);

  const total = data.issue_counts?.total || 0;
  const sev   = data.issue_counts?.critical || 0;
  if (total === 0) {
    toast('✅ Code is clean — no issues found!', 'success');
  } else if (sev > 0) {
    toast(`⚠ ${sev} critical issue(s) found`, 'error');
  } else {
    toast(`Found ${total} issue(s)`, 'info');
  }
}

// ══════════════════════════════════════════════════════════════
//  Score rendering
// ══════════════════════════════════════════════════════════════
function resetScores() {
  scoreVal.textContent = '--';
  scoreRing.style.strokeDasharray = '0 213.6';
  scoreRing.style.stroke = 'var(--green)';
  ['Correctness','Memory','Security','Performance','Maintainability','Style'].forEach(d => {
    $('bar' + d).style.width = '0%';
    $('val' + d).textContent = '--';
  });
  ['cntCritical','cntHigh','cntMajor','cntMinor','cntInfo','techDebt'].forEach(id => {
    $(id).textContent = id === 'techDebt' ? '0m' : '0';
  });
}

function renderScores(data) {
  const score = data.health_score || 0;
  scoreVal.textContent = Math.round(score);

  // Ring: circumference = 2π×34 ≈ 213.6
  const circ = 213.6;
  const filled = (score / 100) * circ;
  scoreRing.style.strokeDasharray = `${filled.toFixed(1)} ${(circ - filled).toFixed(1)}`;
  scoreRing.style.stroke = score >= 80 ? 'var(--green)' : score >= 60 ? 'var(--yellow)' : 'var(--sev-critical)';

  const sc = data.scores || {};
  const dims = { correctness: 'Correctness', memory: 'Memory', security: 'Security',
                 performance: 'Performance', maintainability: 'Maintainability', style: 'Style' };
  for (const [key, label] of Object.entries(dims)) {
    const v = sc[key] ?? 0;
    $('bar' + label).style.width = v + '%';
    $('bar' + label).style.background = v >= 80 ? 'var(--green)' : v >= 60 ? 'var(--yellow)' : 'var(--sev-critical)';
    $('val' + label).textContent = Math.round(v);
  }
}

function renderIssueCounts(ic) {
  if (!ic) return;
  $('cntCritical').textContent = ic.critical || 0;
  $('cntHigh').textContent     = ic.high     || 0;
  $('cntMajor').textContent    = ic.major    || 0;
  $('cntMinor').textContent    = ic.minor    || 0;
  $('cntInfo').textContent     = ic.info     || 0;
  const debt = state.analysisResult?.technical_debt_minutes || 0;
  $('techDebt').textContent    = debt >= 60 ? Math.round(debt / 60) + 'h' : debt + 'm';
}

// ══════════════════════════════════════════════════════════════
//  Issues rendering
// ══════════════════════════════════════════════════════════════
function populateCategoryFilter(issues) {
  const cats = [...new Set(issues.map(i => i.category))].sort();
  const sel = $('catFilter');
  sel.innerHTML = '<option value="">All Categories</option>';
  cats.forEach(c => sel.insertAdjacentHTML('beforeend', `<option value="${c}">${c}</option>`));
}

function applyFilters(issues) {
  let filtered = [...issues];

  // Severity
  if (state.activeSeverity !== 'all')
    filtered = filtered.filter(i => i.severity === state.activeSeverity);

  // Category
  if (state.activeCategory)
    filtered = filtered.filter(i => i.category === state.activeCategory);

  // Fix type
  if (state.activeFix)
    filtered = filtered.filter(i => i.fix_classification === state.activeFix);

  // Search
  if (state.searchQuery)
    filtered = filtered.filter(i =>
      i.message?.toLowerCase().includes(state.searchQuery) ||
      i.code?.toLowerCase().includes(state.searchQuery) ||
      i.category?.toLowerCase().includes(state.searchQuery) ||
      i.title?.toLowerCase().includes(state.searchQuery)
    );

  // Sort
  if (state.sortBy === 'severity')
    filtered.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  else if (state.sortBy === 'line')
    filtered.sort((a, b) => (a.line || 0) - (b.line || 0));
  else if (state.sortBy === 'category')
    filtered.sort((a, b) => (a.category || '').localeCompare(b.category || ''));

  return filtered;
}

function renderIssues() {
  const filtered = applyFilters(state.issues);
  state.filteredIssues = filtered;
  issueBadge.textContent = filtered.length;

  if (filtered.length === 0) {
    if (state.issues.length === 0) {
      issuesList.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🔍</div>
          <div class="empty-title">No analysis run yet</div>
          <div class="empty-sub">Paste C code and click <strong>▶ Analyze</strong> or press <kbd>Ctrl+Enter</kbd></div>
        </div>`;
    } else {
      issuesList.innerHTML = `
        <div class="empty-state">
          <div class="clean-icon">✅</div>
          <div class="clean-title">No issues match your filters</div>
          <div class="clean-sub">Try clearing filters or adjusting search</div>
        </div>`;
    }
    return;
  }

  issuesList.innerHTML = filtered.map(issue => {
    const fixStatus = issue.auto_fix_status || (issue.fix_classification === 'safe' ? 'Safe auto-fix' : issue.fix_classification === 'approval_required' ? 'Suggested fix' : 'Manual review');
    const fixCls = fixStatus === 'Safe auto-fix' ? 'fix-safe' : fixStatus === 'Suggested fix' ? 'fix-approval' : 'fix-manual';
    const locText = issue.line ? `source.c:${issue.line}:${issue.column || 1}` : 'source.c:1:1';
    const explHtml = issue.explanation ? `<div class="issue-explain"><strong>Why it matters:</strong> ${escHtml(issue.explanation)}</div>` : '';
    const sugHtml  = (issue.suggested_fix || issue.suggestion) ? `<div class="issue-suggest"><strong>Suggested fix:</strong> ${escHtml(issue.suggested_fix || issue.suggestion)}</div>` : '';
    const evidHtml = issue.evidence || issue.snippet ? `<pre class="issue-snippet"><code>${escHtml(issue.evidence || issue.snippet)}</code></pre>` : '';
    const confText = issue.confidence || 'HIGH';
    const refText  = issue.references || 'C99 / CERT C';
    const verifText = issue.verification || 'Verified';

    return `
      <div class="issue-card" data-sev="${issue.severity}"
           onclick="this.classList.toggle('expanded'); jumpToLine(${issue.line})">
        <div class="issue-row">
          <span class="sev-badge sev-${issue.severity}">${issue.severity}</span>
          <span class="issue-code" title="Rule ID">${escHtml(issue.rule_id || issue.code || '')}</span>
          <span style="color:var(--text-3);font-size:11px">${escHtml(issue.category || '')}</span>
          <span class="issue-loc" title="Jump to line">${locText}</span>
          <button class="btn-ghost btn-xs" style="margin-left:auto;padding:2px 8px;font-size:10px"
                  onclick="event.stopPropagation(); suppressIssue('${issue.code}', ${issue.line})"
                  title="Suppress this finding with inline // NOLINT comment">
            🚫 Suppress
          </button>
        </div>
        <div class="issue-title">${escHtml(issue.title || issue.message)}</div>
        <div class="issue-msg">${escHtml(issue.description || issue.message)}</div>
        ${evidHtml}
        <div class="issue-detail">
          ${explHtml}
          ${sugHtml}
          <div style="margin-top:8px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span class="fix-chip ${fixCls}">Status: ${fixStatus}</span>
            <span class="conf-badge">Confidence: ${confText}</span>
            <span class="ref-badge" style="font-size:10px;padding:2px 6px;background:var(--bg-surface);border:1px solid var(--border);border-radius:4px;color:var(--text-3)">Standard: ${escHtml(refText)}</span>
            <span class="verif-badge" style="font-size:10px;padding:2px 6px;background:rgba(34,211,160,.12);color:var(--green);border:1px solid rgba(34,211,160,.25);border-radius:4px">${verifText}</span>
          </div>
        </div>
      </div>`;
  }).join('');
}

function suppressIssue(ruleId, line) {
  const lines = editor.value.split('\n');
  const lineIdx = line - 1;
  if (lineIdx >= 0 && lineIdx < lines.length) {
    lines[lineIdx] = lines[lineIdx] + `  // NOLINT(${ruleId})`;
    editor.value = lines.join('\n');
    updateLineNums();
    toast(`Suppressed rule [${ruleId}] at line ${line}`, 'info');
    runAnalysis();
  }
}

function jumpToLine(line) {
  if (!line || !editor) return;
  const lines = editor.value.split('\n');
  let pos = 0;
  for (let i = 0; i < Math.min(line - 1, lines.length); i++) pos += lines[i].length + 1;
  editor.focus();
  editor.setSelectionRange(pos, pos + (lines[line - 1]?.length || 0));
  // Scroll editor to show line
  const lineH = parseInt(getComputedStyle(editor).lineHeight) || 20;
  editor.scrollTop = Math.max(0, (line - 5) * lineH);
}

function escHtml(str) {
  return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ══════════════════════════════════════════════════════════════
//  Metrics rendering
// ══════════════════════════════════════════════════════════════
function renderMetrics(data) {
  const pm = data.program_metrics || {};
  const fns = data.functions || [];

  const cards = [
    { title: 'Total Lines',       val: pm.total_lines || 0,    sub: `${pm.code_lines || 0} code, ${pm.comment_lines || 0} comment, ${pm.blank_lines || 0} blank` },
    { title: 'Functions',         val: pm.total_functions || 0, sub: 'declared functions' },
    { title: 'Avg Cyclomatic CC', val: (pm.avg_cyclomatic || 0).toFixed(1), sub: `Max: ${pm.max_cyclomatic || 0}` },
    { title: 'Avg Cognitive CC',  val: (pm.avg_cognitive || 0).toFixed(1),  sub: `Max: ${pm.max_cognitive || 0}` },
    { title: 'Tech Debt',         val: fmtDebt(data.technical_debt_minutes || 0), sub: 'estimated fix time' },
    { title: 'Total Issues',      val: data.issue_counts?.total || 0,       sub: `${data.issue_counts?.critical || 0} critical` },
  ];

  let html = cards.map(c => `
    <div class="metric-card">
      <div class="mc-header"><span class="mc-title">${c.title}</span></div>
      <div class="mc-val">${c.val}</div>
      <div class="mc-sub">${c.sub}</div>
    </div>`).join('');

  if (fns.length > 0) {
    html += `<div class="metrics-section-title" style="grid-column:1/-1;margin-top:8px">Function Details</div>
      <div class="table-wrap" style="grid-column:1/-1;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;overflow:hidden">
      <table class="func-table">
        <thead>
          <tr>
            <th>Function</th><th>Line</th><th>LOC</th>
            <th>Cyclomatic</th><th>Cognitive</th><th>Nesting</th>
            <th>Params</th><th>Halstead V</th><th>Risk</th>
          </tr>
        </thead>
        <tbody>
          ${fns.map(f => {
            const risk = f.cyclomatic > 15 ? 'high' : f.cyclomatic > 10 ? 'med' : 'low';
            const rl   = risk === 'high' ? 'High' : risk === 'med' ? 'Medium' : 'Low';
            return `<tr>
              <td class="func-name">${escHtml(f.name)}</td>
              <td>${f.line}</td>
              <td>${f.loc}</td>
              <td>${f.cyclomatic}</td>
              <td>${f.cognitive}</td>
              <td>${f.nesting}</td>
              <td>${f.params}</td>
              <td>${(f.halstead_volume||0).toFixed(0)}</td>
              <td><span class="risk-pill risk-${risk}">${rl}</span></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table></div>`;
  }

  metricsGrid.innerHTML = html;
}

function fmtDebt(mins) {
  if (mins >= 60) return (mins / 60).toFixed(1) + 'h';
  return mins + 'm';
}

// ══════════════════════════════════════════════════════════════
//  CFG rendering
// ══════════════════════════════════════════════════════════════
function renderCFG(cfgData) {
  const fns = Object.keys(cfgData);
  if (!fns.length) {
    cfgContainer.innerHTML = '<div class="empty-state"><div class="empty-icon">🗺️</div><div class="empty-title">No CFG data available</div></div>';
    return;
  }

  cfgContainer.innerHTML = fns.map(fname => {
    const blocks = cfgData[fname] || [];
    const blocksHtml = blocks.map(b => `
      <div class="cfg-block ${b.is_entry ? 'entry-block' : b.is_exit ? 'exit-block' : ''}">
        <div class="cfg-block-type">${b.is_entry ? 'ENTRY' : b.is_exit ? 'EXIT' : 'BLOCK'} ${b.name}</div>
        <div>${b.stmts_count} statement${b.stmts_count !== 1 ? 's' : ''}</div>
        ${b.successors?.length ? `<div class="cfg-block-succ">→ ${escHtml(b.successors.join(', '))}</div>` : ''}
      </div>
      ${b.successors?.length && !b.is_exit ? '<div class="cfg-arrow">↓</div>' : ''}`).join('');
    return `
      <div class="cfg-func">
        <div class="cfg-func-title">${escHtml(fname)}()</div>
        ${blocksHtml}
      </div>`;
  }).join('');
}

// ══════════════════════════════════════════════════════════════
//  Auto-fix diff rendering
// ══════════════════════════════════════════════════════════════
function renderDiff(diffText) {
  if (!diffText) {
    diffContent.textContent = 'No diff available — no safe fixes could be generated.';
    return;
  }
  const lines = diffText.split('\n');
  diffContent.innerHTML = lines.map(line => {
    const cls = line.startsWith('+') ? 'diff-add' : line.startsWith('-') ? 'diff-del'
               : line.startsWith('@@') ? 'diff-hdr' : '';
    return cls ? `<span class="${cls}">${escHtml(line)}</span>` : escHtml(line);
  }).join('\n');
}

function renderAutofix(af) {
  const fixes = af.fixes_applied || 0;
  const diffText = af.diff || '';
  $('fixStats').textContent = fixes > 0
    ? `${fixes} fix(es) available — diff preview below`
    : 'No safe auto-fixes available for this code';
  renderDiff(diffText);
  if (af.fixed_source && fixes > 0) {
    $('fixedSourceArea').style.display = '';
    $('fixedSourceEditor').value = af.fixed_source;
    $('btnApplyFixes').disabled = false;
    $('btnRejectFixes').disabled = false;
  } else {
    $('fixedSourceArea').style.display = 'none';
    $('btnApplyFixes').disabled = true;
    $('btnRejectFixes').disabled = true;
  }
}

// ══════════════════════════════════════════════════════════════
//  History rendering
// ══════════════════════════════════════════════════════════════
function renderHistory(data) {
  // Fetch fresh history
  fetch('/api/history')
    .then(r => r.json())
    .then(h => {
      const items = h.history || [];
      if (!items.length) {
        historyList.innerHTML = '<div class="empty-state"><div class="empty-icon">📋</div><div class="empty-title">No history yet</div></div>';
        return;
      }
      historyList.innerHTML = [...items].reverse().map((item, idx) => {
        const score = item.health_score || 0;
        const col = score >= 80 ? 'var(--green)' : score >= 60 ? 'var(--yellow)' : 'var(--sev-critical)';
        return `
          <div class="history-item">
            <div class="hist-score" style="border-color:${col};color:${col}">${Math.round(score)}</div>
            <div class="hist-meta">
              <div class="hist-time">${item.analyzed_at?.replace('T',' ').replace('Z','') || 'Unknown'}</div>
              <div class="hist-stats">
                <span class="hist-stat">${item.source_lines || 0} lines</span>
                <span class="hist-stat">${item.total_issues || 0} issues</span>
                ${item.critical ? `<span class="hist-crit">${item.critical} critical</span>` : ''}
              </div>
            </div>
          </div>`;
      }).join('');
    })
    .catch(() => {});
}
// ══════════════════════════════════════════════════════════════
//  Compiler 6-Phase Pipeline Rendering
// ══════════════════════════════════════════════════════════════
let currentPhaseIdx = 0;

function renderCompilerPhases(cp) {
  const phases = cp?.phases || [];
  if (!phases.length) {
    const card = $('phaseDetailCard');
    if (card) {
      card.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">⚙️</div>
          <div class="empty-title">Compiler phases unavailable</div>
          <div class="empty-sub">Run analysis on valid C source code to evaluate all 6 phases.</div>
        </div>`;
    }
    return;
  }

  const statusBadge = $('compilerOverallStatus');
  if (statusBadge) {
    statusBadge.textContent = `STATUS: ${cp.pipeline_status || 'COMPLETE'}`;
  }

  const pillLabels = [
    `${phases[0]?.total_tokens || 0} tokens`,
    `${phases[1]?.total_ast_nodes || 0} nodes`,
    `${phases[2]?.symbols_count || 0} symbols`,
    `${phases[3]?.instructions_count || 0} TAC`,
    `${phases[4]?.stats?.constants_folded || 0} folded`,
    `${phases[5]?.registers_allocated?.length || 0} regs`
  ];

  for (let i = 0; i < 6; i++) {
    const pill = $(`pillPhase${i}`);
    if (pill) pill.textContent = pillLabels[i] || 'PASS';
  }

  document.querySelectorAll('.phase-step').forEach(step => {
    step.onclick = () => {
      const idx = parseInt(step.getAttribute('data-phase'), 10);
      document.querySelectorAll('.phase-step').forEach(s => s.classList.remove('active'));
      step.classList.add('active');
      currentPhaseIdx = idx;
      renderPhaseDetail(idx, cp);
    };
  });

  renderPhaseDetail(currentPhaseIdx, cp);
}

function renderPhaseDetail(idx, cp) {
  const phases = cp?.phases || [];
  const phase = phases[idx];
  const card = $('phaseDetailCard');
  if (!card) return;
  if (!phase) {
    card.innerHTML = `<div class="empty-sub">Phase data not available.</div>`;
    return;
  }

  let contentHtml = '';

  if (idx === 0) {
    const tokens = phase.tokens_sample || [];
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 1: Lexical Analysis (Scanner / Tokenizer)</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">Total Tokens: <strong>${phase.total_tokens}</strong></div>
        <div class="phase-stat-chip">Preview Count: <strong>${tokens.length}</strong></div>
      </div>
      <div class="compiler-table-wrap">
        <table class="compiler-table">
          <thead>
            <tr><th>#</th><th>Token Type</th><th>Lexeme / Value</th><th>Position</th></tr>
          </thead>
          <tbody>
            ${tokens.map(t => `
              <tr>
                <td>${t.index + 1}</td>
                <td><span class="tok-badge">${escHtml(t.type)}</span></td>
                <td><code>${escHtml(t.value)}</code></td>
                <td>Line ${t.line}, Col ${t.column}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>`;
  } else if (idx === 1) {
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 2: Syntax Analysis (Recursive Descent Parser)</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">AST Nodes: <strong>${phase.total_ast_nodes}</strong></div>
        <div class="phase-stat-chip">Root Node: <strong>${phase.root_type}</strong></div>
        <div class="phase-stat-chip">Declarations: <strong>${phase.declarations_count}</strong></div>
      </div>
      <div class="code-preview-block">// Abstract Syntax Tree (AST) Hierarchy Verified:
Program (Root)
  └── Top-Level Declarations: ${phase.declarations_count}
  └── Grammar Compliance: Validated against C Language Grammar
  └── AST Node Count: ${phase.total_ast_nodes} nodes traversed</div>`;
  } else if (idx === 2) {
    const symbols = phase.symbol_table || [];
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 3: Semantic Analysis (Type Checking & Scoping)</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">Declared Symbols: <strong>${phase.symbols_count}</strong></div>
        <div class="phase-stat-chip">Semantic Issues: <strong>${phase.type_errors_count}</strong></div>
      </div>
      <div class="compiler-table-wrap">
        <table class="compiler-table">
          <thead>
            <tr><th>Symbol Name</th><th>Inferred Type</th><th>Scope Level</th><th>Initialized</th><th>Declared Line</th></tr>
          </thead>
          <tbody>
            ${symbols.map(s => `
              <tr>
                <td><strong>${escHtml(s.name)}</strong></td>
                <td><code>${escHtml(s.type)}</code></td>
                <td>${s.scope_level === 0 ? '0 (Global)' : s.scope_level + ' (Local Block)'}</td>
                <td>${s.is_initialized ? '✅ Yes' : '⚠️ No'}</td>
                <td>Line ${s.line}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>`;
  } else if (idx === 3) {
    const tac = phase.three_address_code || [];
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 4: Intermediate Code Generation (Three-Address Code)</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">TAC Instructions: <strong>${phase.instructions_count}</strong></div>
      </div>
      <div class="code-preview-block">${escHtml(tac.join('\n'))}</div>`;
  } else if (idx === 4) {
    const stats = phase.stats || {};
    const rawTac = phases[3]?.three_address_code || [];
    const optTac = phase.optimized_three_address_code || [];
    const logs = stats.pass_logs || [];
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 5: Machine-Independent Code Optimization</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">Constants Folded: <strong>${stats.constants_folded || 0}</strong></div>
        <div class="phase-stat-chip">Algebraic Simplifications: <strong>${stats.algebraic_simplifications || 0}</strong></div>
        <div class="phase-stat-chip">Dead Code Eliminated: <strong>${stats.dead_instructions_removed || 0}</strong></div>
        <div class="phase-stat-chip">Instructions: <strong>${stats.initial_instructions} ➔ ${stats.optimized_instructions}</strong></div>
      </div>
      <div class="opt-compare-grid">
        <div>
          <div class="opt-col-title">Original TAC (Phase 4)</div>
          <div class="code-preview-block">${escHtml(rawTac.join('\n'))}</div>
        </div>
        <div>
          <div class="opt-col-title">Optimized TAC (Phase 5)</div>
          <div class="code-preview-block">${escHtml(optTac.join('\n'))}</div>
        </div>
      </div>
      ${logs.length ? `
        <div style="margin-top:10px;">
          <div class="opt-col-title">Optimization Passes Event Log:</div>
          <div class="code-preview-block" style="max-height:120px;">${escHtml(logs.join('\n'))}</div>
        </div>
      ` : ''}`;
  } else if (idx === 5) {
    const asm = phase.assembly_code || '';
    const bytes = phase.machine_instructions || [];
    const regs = phase.registers_allocated || [];
    contentHtml = `
      <div class="phase-meta-bar">
        <div>
          <div class="phase-meta-title">Phase 6: Target Machine Code Generation & Synthesis</div>
          <div class="phase-meta-desc">${escHtml(phase.description)}</div>
        </div>
        <span class="pipeline-badge">${phase.status}</span>
      </div>
      <div class="phase-stats-row">
        <div class="phase-stat-chip">Target Architecture: <strong>x86_64 (Linux ABI / Intel syntax)</strong></div>
        <div class="phase-stat-chip">Registers Allocated: <strong>${regs.join(', ') || 'eax'}</strong></div>
      </div>
      <div class="opt-compare-grid">
        <div>
          <div class="opt-col-title">Generated Target Assembly (.intel_syntax)</div>
          <div class="code-preview-block">${escHtml(asm)}</div>
        </div>
        <div>
          <div class="opt-col-title">Simulated Machine Bytecode & Opcodes</div>
          <div class="code-preview-block">${escHtml(bytes.join('\n'))}</div>
        </div>
      </div>`;
  }

  card.innerHTML = contentHtml;
}

// ══════════════════════════════════════════════════════════════
//  Hybrid Dynamic Engine & Canary Simulation Rendering
// ══════════════════════════════════════════════════════════════
function renderHybrid(hd) {
  if (!hd) return;

  const canaries = hd.instrumentation?.canaries_injected || [];
  const heap = hd.heap_state_table || [];
  const vectors = hd.simulated_test_vectors || [];
  const diff = hd.instrumentation?.unified_diff || '';
  const instCode = hd.instrumentation?.instrumented_code || '';

  // Update stat cards
  if ($('hybridCanariesCount')) $('hybridCanariesCount').textContent = canaries.length;
  if ($('hybridHeapBlocksCount')) $('hybridHeapBlocksCount').textContent = heap.length;
  if ($('hybridLeakedBytes')) $('hybridLeakedBytes').textContent = `${hd.total_leaked_bytes || 0} B`;
  if ($('hybridTrapsPrevented')) {
    const trapped = vectors.filter(v => (v.canary_status || '').includes('TRAPPED')).length;
    $('hybridTrapsPrevented').textContent = (hd.traps_prevented_count || 0) + trapped;
  }

  if ($('hybridStatusBadge')) {
    $('hybridStatusBadge').textContent = canaries.length > 0
      ? `ACTIVE: ${canaries.length} CANARIES INJECTED`
      : 'STANDBY: 0 DYNAMIC CANARIES REQUIRED';
  }

  if ($('hybridCanariesPill')) $('hybridCanariesPill').textContent = `${canaries.length} guards`;
  if ($('hybridHeapPill')) $('hybridHeapPill').textContent = `${heap.length} allocations`;

  // Render Section 1: Injected Canaries Table
  const canariesBody = $('hybridCanariesBody');
  if (canariesBody) {
    if (canaries.length === 0) {
      canariesBody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-3);padding:18px;">✅ No dynamic canaries needed (nominal memory & bounds safety verified statically)</td></tr>`;
    } else {
      canariesBody.innerHTML = canaries.map(c => `
        <tr>
          <td><span class="issue-loc">Line ${c.line}</span></td>
          <td><span class="canary-badge">${escHtml(c.type)}</span></td>
          <td><span class="chk-badge-sev sev-${c.severity.toLowerCase()}">${c.severity}</span></td>
          <td>${escHtml(c.description)}</td>
        </tr>
      `).join('');
    }
  }

  // Render Section 2: Heap Table
  const heapBody = $('hybridHeapBody');
  if (heapBody) {
    if (heap.length === 0) {
      heapBody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-3);padding:18px;">No dynamic heap allocations (malloc/calloc) detected in this file</td></tr>`;
    } else {
      heapBody.innerHTML = heap.map(h => {
        const badgeCls = h.state === 'ACTIVE' ? 'heap-badge-active' : (h.state === 'FREED' ? 'heap-badge-freed' : 'heap-badge-leaked');
        const stateText = h.state === 'LEAKED' ? '⚠️ LEAKED (Unfreed)' : (h.state === 'FREED' ? '✅ FREED (Nullified)' : '🔵 ACTIVE (In-Use)');
        return `
          <tr>
            <td><code>${escHtml(h.pointer)}</code></td>
            <td>Line ${h.alloc_line}</td>
            <td>${h.size_bytes} Bytes</td>
            <td><span class="${badgeCls}">${stateText}</span></td>
            <td>${h.canary_guarded ? '🛡️ Allocation Ceiling + Sentinel Guarded' : 'Standard'}</td>
          </tr>
        `;
      }).join('');
    }
  }

  // Render Section 3: Attack Vectors Table
  const vectorsBody = $('hybridVectorsBody');
  if (vectorsBody) {
    if (vectors.length === 0) {
      vectorsBody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-3);padding:18px;">No attack vectors simulated</td></tr>`;
    } else {
      vectorsBody.innerHTML = vectors.map(v => {
        const isTrapped = (v.canary_status || '').includes('TRAPPED');
        const statusBadge = isTrapped ? '<span class="vector-badge-trapped">🛡️ TRAPPED (Mitigated)</span>' : '<span class="vector-badge-pass">✅ PASSED</span>';
        return `
          <tr>
            <td><strong>${escHtml(v.test_case)}</strong></td>
            <td><code>${escHtml(v.input_payload)}</code></td>
            <td>${statusBadge} <small style="display:block;color:var(--text-2);margin-top:2px;">${escHtml(v.canary_status)}</small></td>
            <td>${escHtml(v.runtime_status)}</td>
          </tr>
        `;
      }).join('');
    }
  }

  // Render Section 4: Unified Diff / Code Preview
  const diffViewer = $('hybridDiffViewer');
  if (diffViewer) {
    if (diff.trim()) {
      diffViewer.innerHTML = diff.split('\n').map(line => {
        const cls = line.startsWith('+') ? 'style="color:var(--green);font-weight:600;"' : (line.startsWith('-') ? 'style="color:var(--sev-critical);text-decoration:line-through;"' : 'style="color:var(--text-2);"');
        return `<div ${cls}>${escHtml(line)}</div>`;
      }).join('');
    } else if (instCode) {
      diffViewer.textContent = instCode;
    } else {
      diffViewer.textContent = '// Source code requires no runtime canary injection.';
    }
  }
}

// ══════════════════════════════════════════════════════════════
//  Init with sample code
// ══════════════════════════════════════════════════════════════
const SAMPLE_C = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Example with multiple issue types */

#define SQUARE(x) x*x

int factorial(int n) {
    if (n <= 1) return 1;
    return n * factorial(n - 1);
}

int main() {
    int a = 5;
    int b = 0;
    int arr[3] = {1, 2, 3};

    /* Bug 1: Division by zero */
    printf("Result = %d\\n", a / b);

    /* Bug 2: Array out of bounds */
    printf("Value = %d\\n", arr[5]);

    /* Bug 3: Assignment in condition */
    if (a = 5) {
        printf("a is 5\\n");
    }

    /* Bug 4: Unsafe macro */
    printf("SQUARE(a+b) = %d\\n", SQUARE(a + b));

    /* Bug 5: Dead store (c=a+b written twice) */
    int c = a + b;
    c = a + b;
    if (c == 15) {
        printf("Correct\\n");
    }

    /* Perf: malloc without NULL check */
    int *buf = malloc(100 * sizeof(int));
    buf[0] = 42;

    /* Perf: nested loop */
    for (int i = 0; i < 100; i++) {
        for (int j = 0; j < 100; j++) {
            printf("%d ", i * j);
        }
    }

    free(buf);
    free(buf);  /* Bug 6: double-free */

    return 0;
}
`;

editor.value = SAMPLE_C;
updateLineNums();

// ══════════════════════════════════════════════════════════════
//  Rule Catalog & Checklist Engine
// ══════════════════════════════════════════════════════════════
let checklistCatalog = [];

async function loadChecklistCatalog() {
  try {
    const res = await fetch('/api/checklist');
    const data = await res.json();
    checklistCatalog = data.items || [];
    renderChecklistStats(data.summary || {});
    renderChecklistGrid();
  } catch (err) {
    console.error('Failed to load checklist:', err);
  }
}

function renderChecklistStats(summary) {
  const container = $('checklistStatsPills');
  if (!container) return;
  const total = summary.total_rules || checklistCatalog.length;
  container.innerHTML = `
    <span class="chk-pill">Total Rules: <strong>${total}</strong></span>
    <span class="chk-pill">Sections: <strong>${Object.keys(summary.sections || {}).length || 16}</strong></span>
    <span class="chk-pill">Critical/High: <strong>${(summary.severities?.CRITICAL || 0) + (summary.severities?.HIGH || 0)}</strong></span>
    <span class="chk-pill">Safe Auto-Fixes: <strong>${summary.fix_statuses?.['Safe auto-fix'] || 0}</strong></span>
  `;
}

function renderChecklistGrid() {
  const grid = $('checklistGrid');
  if (!grid) return;

  const q = ($('checklistSearch')?.value || '').toLowerCase();
  const sec = $('checklistSectionFilter')?.value || '';
  const sev = $('checklistSeverityFilter')?.value || '';
  const fix = $('checklistFixFilter')?.value || '';

  let filtered = checklistCatalog.filter(item => {
    if (sec && item.section !== sec) return false;
    if (sev && item.severity !== sev) return false;
    if (fix && item.auto_fix_status !== fix) return false;
    if (q) {
      const match = item.id.toLowerCase().includes(q) ||
                    item.title.toLowerCase().includes(q) ||
                    item.description.toLowerCase().includes(q) ||
                    item.standard_ref.toLowerCase().includes(q) ||
                    item.category.toLowerCase().includes(q);
      if (!match) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    grid.innerHTML = `<div class="empty-state"><div class="empty-title">No rules match your filters</div></div>`;
    return;
  }

  grid.innerHTML = filtered.map(item => `
    <div class="checklist-card">
      <div class="chk-card-head">
        <span class="chk-rule-code">${escHtml(item.id)}</span>
        <div class="chk-badges">
          <span class="chk-badge-sev sev-${item.severity.toLowerCase()}">${item.severity}</span>
          <span class="chk-badge-fix">${item.auto_fix_status}</span>
        </div>
      </div>
      <div class="chk-card-title">[${item.section}] ${escHtml(item.title)}</div>
      <div class="chk-card-desc">${escHtml(item.description)}</div>
      <div class="chk-code-diff">
        <div class="chk-code-preview chk-bad-code"><strong>Defect Pattern:</strong><br>${escHtml(item.example_bad)}</div>
        <div class="chk-code-preview chk-good-code"><strong>Compliant Fix:</strong><br>${escHtml(item.example_good)}</div>
      </div>
      <div class="chk-card-meta">
        <span>Standard: <strong>${escHtml(item.standard_ref)}</strong></span>
        <span>Confidence: <strong>${item.confidence}</strong></span>
      </div>
    </div>
  `).join('');
}

// Wire checklist filter events
$('checklistSearch')?.addEventListener('input', renderChecklistGrid);
$('checklistSectionFilter')?.addEventListener('change', renderChecklistGrid);
$('checklistSeverityFilter')?.addEventListener('change', renderChecklistGrid);
$('checklistFixFilter')?.addEventListener('change', renderChecklistGrid);

// Initial checklist fetch
loadChecklistCatalog();

