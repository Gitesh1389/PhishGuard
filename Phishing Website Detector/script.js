const urlCheckForm = document.querySelector('#url-check-form');
const checkStatus = document.querySelector('#check-status');
const urlInput = document.querySelector('#url-input');
const historyRows = document.querySelector('#history-rows');
const historyEmpty = document.querySelector('#history-empty');
const historyTableWrap = document.querySelector('#history-table-wrap');
const clearHistoryButton = document.querySelector('#clear-history-button');
const historyStorageMessage = document.querySelector('#history-storage-message');
const dashboardTotal = document.querySelector('#dashboard-total');
const dashboardClear = document.querySelector('#dashboard-clear');
const dashboardSuspicious = document.querySelector('#dashboard-suspicious');
const dashboardCaution = document.querySelector('#dashboard-caution');
const recentScansList = document.querySelector('#recent-scans-list');
const recentScansEmpty = document.querySelector('#recent-scans-empty');

const historyStorageKey = 'phishguard-scan-history';

const suspiciousKeywords = [
  'login',
  'verify',
  'update',
  'secure',
  'account',
  'password',
  'bank'
];

function isIpAddress(hostname) {
  const normalizedHostname = hostname.replace(/^\[|\]$/g, '');
  const ipv4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/;

  if (ipv4Pattern.test(normalizedHostname)) {
    return normalizedHostname.split('.').every((part) => Number(part) <= 255);
  }

  return normalizedHostname.includes(':');
}

function analyzeUrl(input) {
  const trimmedInput = input.trim();
  const candidate = /^[a-z][a-z\d+.-]*:\/\//i.test(trimmedInput)
    ? trimmedInput
    : `http://${trimmedInput}`;
  let parsedUrl;

  try {
    parsedUrl = new URL(candidate);
  } catch {
    return { error: 'Enter a valid web address, such as example.com or https://example.com.' };
  }

  if (!['http:', 'https:'].includes(parsedUrl.protocol) || !parsedUrl.hostname) {
    return { error: 'Enter a valid web address that starts with http:// or https://.' };
  }

  const reasons = [];
  let riskScore = 0;
  const addWarning = (reason, points) => {
    reasons.push(reason);
    riskScore += points;
  };

  if (parsedUrl.protocol !== 'https:') {
    addWarning('The address does not use HTTPS, so its connection may not be encrypted.', 20);
  }

  if (isIpAddress(parsedUrl.hostname)) {
    addWarning('The website uses an IP address instead of a regular domain name.', 30);
  }

  if (trimmedInput.length > 75) {
    addWarning(`The URL is unusually long (${trimmedInput.length} characters; the limit is 75).`, 15);
  }

  const normalizedUrl = trimmedInput.toLowerCase();
  const foundKeywords = suspiciousKeywords.filter((keyword) => normalizedUrl.includes(keyword));
  foundKeywords.forEach((keyword) => {
    addWarning(`The URL contains the suspicious keyword "${keyword}".`, 10);
  });

  if (trimmedInput.includes('@')) {
    addWarning('The URL contains an @ symbol, which can disguise the actual destination.', 30);
  }

  const hostnameHyphenCount = (parsedUrl.hostname.match(/-/g) || []).length;
  if (hostnameHyphenCount > 2) {
    addWarning(`The domain contains ${hostnameHyphenCount} hyphens, which is unusually many.`, 15);
  }

  return { reasons, riskScore: Math.min(riskScore, 100) };
}

function showResult(result) {
  checkStatus.replaceChildren();
  checkStatus.className = 'results-content result-card';

  if (result.error) {
    checkStatus.classList.add('result-card--warning');
    const title = document.createElement('h3');
    title.className = 'result-title';
    title.textContent = 'Invalid URL';
    const message = document.createElement('p');
    message.className = 'result-summary';
    message.textContent = result.error;
    checkStatus.append(title, message);
    return;
  }

  const warningCount = result.reasons.length;
  const resultClass = warningCount > 1
    ? 'result-card--danger'
    : warningCount === 1
      ? 'result-card--warning'
      : 'result-card--clear';
  const titleText = warningCount > 1
    ? 'Suspicious URL'
    : warningCount === 1
      ? 'Caution: A warning was found'
      : 'No obvious suspicious patterns found';

  checkStatus.classList.add(resultClass);

  const title = document.createElement('h3');
  title.className = 'result-title';
  title.textContent = titleText;
  const score = document.createElement('p');
  score.className = 'result-score';
  score.textContent = `Heuristic risk score: ${result.riskScore}/100`;
  checkStatus.append(title, score);

  if (warningCount > 0) {
    const reasonsList = document.createElement('ul');
    reasonsList.className = 'result-reasons';
    result.reasons.forEach((reason) => {
      const item = document.createElement('li');
      item.textContent = reason;
      reasonsList.append(item);
    });
    checkStatus.append(reasonsList);
  } else {
    const summary = document.createElement('p');
    summary.className = 'result-summary';
    summary.textContent = 'The basic checks did not find any of the warning signs this tool looks for.';
    checkStatus.append(summary);
  }

  const disclaimer = document.createElement('p');
  disclaimer.className = 'result-disclaimer';
  disclaimer.textContent = 'This basic check cannot determine whether a site is safe. Verify links independently before visiting.';
  checkStatus.append(disclaimer);
}

function setHistoryStorageMessage(message) {
  historyStorageMessage.textContent = message;
  historyStorageMessage.hidden = !message;
}

function loadScanHistory() {
  try {
    const savedHistory = window.localStorage.getItem(historyStorageKey);
    if (!savedHistory) {
      return [];
    }

    const parsedHistory = JSON.parse(savedHistory);
    return Array.isArray(parsedHistory)
      ? parsedHistory.filter((entry) => entry && typeof entry.url === 'string')
      : [];
  } catch {
    setHistoryStorageMessage('Scan history is unavailable because browser storage could not be read.');
    return [];
  }
}

let scanHistory = loadScanHistory();

function getHistoryStatus(result) {
  if (result.error) {
    return { label: 'Invalid URL', style: 'caution', riskScore: null };
  }

  if (result.reasons.length > 1) {
    return { label: 'Suspicious URL', style: 'suspicious', riskScore: result.riskScore };
  }

  if (result.reasons.length === 1) {
    return { label: 'Caution', style: 'caution', riskScore: result.riskScore };
  }

  return { label: 'No obvious suspicious patterns found', style: 'clear', riskScore: result.riskScore };
}

function renderScanHistory() {
  historyRows.replaceChildren();
  historyEmpty.hidden = scanHistory.length > 0;
  historyTableWrap.hidden = scanHistory.length === 0;
  clearHistoryButton.disabled = scanHistory.length === 0;

  scanHistory.forEach((entry) => {
    const row = document.createElement('tr');
    const urlCell = document.createElement('td');
    urlCell.dataset.label = 'URL';
    urlCell.textContent = entry.url;

    const statusCell = document.createElement('td');
    statusCell.dataset.label = 'Detection status';
    const statusBadge = document.createElement('span');
    const statusStyles = {
      'No obvious suspicious patterns found': 'clear',
      Caution: 'caution',
      'Suspicious URL': 'suspicious',
      'Invalid URL': 'caution'
    };
    statusBadge.className = `history-status history-status--${statusStyles[entry.status] || 'caution'}`;
    statusBadge.textContent = entry.status;
    statusCell.append(statusBadge);

    const scoreCell = document.createElement('td');
    scoreCell.dataset.label = 'Risk score';
    scoreCell.textContent = Number.isFinite(entry.riskScore) ? `${entry.riskScore}/100` : 'N/A';

    const dateCell = document.createElement('td');
    dateCell.dataset.label = 'Date and time';
    const scannedAt = new Date(entry.scannedAt);
    dateCell.textContent = Number.isNaN(scannedAt.getTime())
      ? 'Unknown date'
      : scannedAt.toLocaleString();

    row.append(urlCell, statusCell, scoreCell, dateCell);
    historyRows.append(row);
  });

  renderDashboard();
}

function renderDashboard() {
  const clearCount = scanHistory.filter((entry) => entry.status === 'No obvious suspicious patterns found').length;
  const suspiciousCount = scanHistory.filter((entry) => entry.status === 'Suspicious URL').length;
  const cautionCount = scanHistory.filter((entry) => entry.status === 'Caution' || entry.status === 'Invalid URL').length;

  dashboardTotal.textContent = String(scanHistory.length);
  dashboardClear.textContent = String(clearCount);
  dashboardSuspicious.textContent = String(suspiciousCount);
  dashboardCaution.textContent = String(cautionCount);

  const recentEntries = scanHistory.slice(0, 5);
  recentScansList.replaceChildren();
  recentScansEmpty.hidden = recentEntries.length > 0;

  recentEntries.forEach((entry) => {
    const item = document.createElement('li');
    item.className = 'recent-scan';

    const url = document.createElement('p');
    url.className = 'recent-scan-url';
    url.textContent = entry.url;

    const meta = document.createElement('div');
    meta.className = 'recent-scan-meta';
    const status = document.createElement('span');
    const statusStyle = entry.status === 'Suspicious URL'
      ? 'suspicious'
      : entry.status === 'No obvious suspicious patterns found'
        ? 'clear'
        : 'caution';
    status.className = `recent-status recent-status--${statusStyle}`;
    status.textContent = entry.status;

    const score = document.createElement('span');
    score.textContent = Number.isFinite(entry.riskScore) ? `${entry.riskScore}/100` : 'N/A';
    meta.append(status, score);

    const date = document.createElement('time');
    date.className = 'recent-scan-date';
    const scannedAt = new Date(entry.scannedAt);
    if (!Number.isNaN(scannedAt.getTime())) {
      date.dateTime = scannedAt.toISOString();
      date.textContent = scannedAt.toLocaleString();
    } else {
      date.textContent = 'Unknown date';
    }

    item.append(url, meta, date);
    recentScansList.append(item);
  });
}

function saveScanHistoryEntry(url, result) {
  const status = getHistoryStatus(result);
  const entry = {
    url,
    status: status.label,
    riskScore: status.riskScore,
    scannedAt: new Date().toISOString()
  };
  const updatedHistory = [entry, ...scanHistory];

  try {
    window.localStorage.setItem(historyStorageKey, JSON.stringify(updatedHistory));
    scanHistory = updatedHistory;
    setHistoryStorageMessage('');
  } catch {
    setHistoryStorageMessage('This scan was checked, but browser storage could not save it.');
  }

  renderScanHistory();
}

clearHistoryButton.addEventListener('click', () => {
  if (!window.confirm('Clear all saved scan history from this browser?')) {
    return;
  }

  try {
    window.localStorage.removeItem(historyStorageKey);
    scanHistory = [];
    setHistoryStorageMessage('');
  } catch {
    setHistoryStorageMessage('Browser storage could not clear the saved scan history.');
  }

  renderScanHistory();
});

renderScanHistory();

urlCheckForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const input = urlInput.value;

  if (!input.trim()) {
    showResult({ error: 'Enter a web address to check.' });
    urlInput.focus();
    return;
  }

  const result = analyzeUrl(input);
  showResult(result);
  saveScanHistoryEntry(input.trim(), result);
});
