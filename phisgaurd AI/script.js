// Local State Management
let scanHistory = JSON.parse(localStorage.getItem('phishguard_history')) || [];

// Initialization
document.addEventListener('DOMContentLoaded', () => {
  updateDashboardStats();
  renderHistoryTable();
});

// Tab Switcher
function switchTab(tabId) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(el => el.classList.remove('active'));

  const targetTab = document.getElementById(`tab-${tabId}`);
  if (targetTab) {
    targetTab.classList.add('active');
  }

  // Highlight navigation button
  const activeBtn = Array.from(document.querySelectorAll('.nav-btn')).find(btn => 
    btn.getAttribute('onclick')?.includes(tabId)
  );
  if (activeBtn) activeBtn.classList.add('active');
}

// Preset Loader for Hackathon Presentation
function loadPreset(presetType) {
  if (presetType === 'safe-url') {
    switchTab('url-scanner');
    document.getElementById('url-input').value = 'https://www.github.com/explore';
  } else if (presetType === 'suspicious-url') {
    switchTab('url-scanner');
    document.getElementById('url-input').value = 'http://secure-login-account-update-portal.free-site.info/login.php';
  } else if (presetType === 'phishing-msg') {
    switchTab('msg-scanner');
    document.getElementById('msg-input').value = 'URGENT! Your online bank account has been flagged. Verify immediately within 12 hours or access will be blocked: http://192.168.1.1/verify-account';
  }
}

// Rule Engine: URL Analysis
function analyzeURL(urlStr) {
  let score = 0;
  let warnings = [];
  let cleanUrl = urlStr.trim().toLowerCase();

  // Rule 1: HTTP Protocol Check
  if (cleanUrl.startsWith('http://')) {
    score += 25;
    warnings.push('⚠️ Unsecured HTTP connection (Missing HTTPS encryption certificate).');
  } else if (!cleanUrl.startsWith('https://')) {
    score += 10;
    warnings.push('⚠️ Missing standard protocol header (e.g. https://).');
  }

  // Rule 2: IP Address in Hostname
  const ipPattern = /(http:\/\/|https:\/\/)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/;
  if (ipPattern.test(cleanUrl)) {
    score += 35;
    warnings.push('🚨 Uses raw IP address instead of a trusted domain name.');
  }

  // Rule 3: Suspicious Keywords
  const sensitiveKeywords = ['login', 'verify', 'account', 'password', 'security', 'urgent', 'update', 'reward', 'winner', 'banking', 'free', 'confirm', 'credential'];
  let foundKeywords = sensitiveKeywords.filter(word => cleanUrl.includes(word));
  if (foundKeywords.length > 0) {
    score += Math.min(foundKeywords.length * 12, 30);
    warnings.push(`⚠️ Suspicious target words detected: "${foundKeywords.join(', ')}".`);
  }

  // Rule 4: Excessive Subdomains / Hyphens
  let domainPart = cleanUrl.replace(/(http:\/\/|https:\/\/)/, '').split('/')[0];
  let subdomains = domainPart.split('.');
  if (subdomains.length > 3) {
    score += 20;
    warnings.push(`⚠️ Excessive subdomains detected (${subdomains.length} levels).`);
  }
  if ((domainPart.match(/-/g) || []).length > 2) {
    score += 15;
    warnings.push('⚠️ High count of hyphens in domain string (Common in fake clone domains).');
  }

  // Rule 5: Suspicious TLD / Free Domain Hostings
  const suspiciousTLDs = ['.info', '.xyz', '.top', '.club', '.online', '.site', '.tk', '.ml', '.ga', '.cf', '.gq'];
  if (suspiciousTLDs.some(tld => domainPart.endsWith(tld))) {
    score += 20;
    warnings.push('🚨 Uses high-risk or low-cost TLD frequently associated with phishing.');
  }

  // Rule 6: URL Shorteners
  const shorteners = ['bit.ly', 'tinyurl.com', 'is.gd', 'buff.ly', 'ow.ly', 't.co'];
  if (shorteners.some(s => cleanUrl.includes(s))) {
    score += 15;
    warnings.push('⚠️ Contains shortened URL service masking the final target destination.');
  }

  // Rule 7: Excessive Length
  if (cleanUrl.length > 75) {
    score += 10;
    warnings.push(`⚠️ Abnormally long URL (${cleanUrl.length} characters).`);
  }

  score = Math.min(score, 100);
  return { score, warnings };
}

// Rule Engine: Message Analysis
function analyzeMessage(text) {
  let score = 0;
  let warnings = [];
  let content = text.toLowerCase();

  // Rule 1: Artificial Urgency & Fear Tactics
  const urgencyWords = ['urgent', 'immediately', 'suspended', 'blocked', 'expired', 'within 24 hours', 'action required', 'unauthorized', 'threat', 'restricted'];
  let foundUrgency = urgencyWords.filter(w => content.includes(w));
  if (foundUrgency.length > 0) {
    score += Math.min(foundUrgency.length * 15, 35);
    warnings.push(`🚨 High-urgency/fear language detected: "${foundUrgency.join(', ')}".`);
  }

  // Rule 2: Request for Credentials / OTP / Financial Info
  const credentialTerms = ['otp', 'one-time password', 'pin', 'ssn', 'social security', 'cvv', 'card number', 'verify password'];
  let foundCreds = credentialTerms.filter(w => content.includes(w));
  if (foundCreds.length > 0) {
    score += 35;
    warnings.push(`🚨 Requests sensitive security credentials: "${foundCreds.join(', ')}".`);
  }

  // Rule 3: Reward / Lottery Scam Language
  const rewardWords = ['congratulations', 'winner', 'selected', 'claim prize', 'cash reward', 'free gift', 'lottery'];
  let foundRewards = rewardWords.filter(w => content.includes(w));
  if (foundRewards.length > 0) {
    score += 25;
    warnings.push(`⚠️ Unsolicited reward/lottery scam keywords found: "${foundRewards.join(', ')}".`);
  }

  // Rule 4: Action Triggers
  const actionTriggers = ['click here', 'click link', 'verify immediately', 'update now', 'log in now'];
  if (actionTriggers.some(w => content.includes(w))) {
    score += 15;
    warnings.push('⚠️ Explicit call-to-action directive detected (e.g. "Click here", "Log in now").');
  }

  // Rule 5: Presence of Embedded Links / IP Addresses
  if (content.includes('http://') || content.includes('https://') || content.includes('www.')) {
    score += 15;
    warnings.push('🔗 Message contains direct web hyperlinks.');
  }

  score = Math.min(score, 100);
  return { score, warnings };
}

// Risk Level Helper
function getRiskLevel(score) {
  if (score <= 30) return { level: 'Low Risk', badgeClass: 'low', emoji: '🟢', recommend: 'The input appears standard. Maintain normal security practices.' };
  if (score <= 60) return { level: 'Suspicious', badgeClass: 'suspicious', emoji: '🟡', recommend: 'Exercise caution. Avoid entering sensitive details unless domain identity is verified.' };
  return { level: 'High Risk', badgeClass: 'high', emoji: '🔴', recommend: 'Do not click links, open attachments, or share OTPs. This input matches known phishing patterns.' };
}

// Handle URL Scan Form
function handleURLScan(e) {
  e.preventDefault();
  const url = document.getElementById('url-input').value;
  const loader = document.getElementById('url-loader');
  const resultBox = document.getElementById('url-result');

  loader.classList.remove('hidden');
  resultBox.classList.add('hidden');

  setTimeout(() => {
    loader.classList.add('hidden');
    const { score, warnings } = analyzeURL(url);
    const risk = getRiskLevel(score);

    displayResult('url-result', 'URL Analysis', url, score, risk, warnings);
    saveScanHistory('URL', url, score, risk.level);
  }, 600);
}

// Handle Message Scan Form
function handleMessageScan(e) {
  e.preventDefault();
  const msg = document.getElementById('msg-input').value;
  const loader = document.getElementById('msg-loader');
  const resultBox = document.getElementById('msg-result');

  loader.classList.remove('hidden');
  resultBox.classList.add('hidden');

  setTimeout(() => {
    loader.classList.add('hidden');
    const { score, warnings } = analyzeMessage(msg);
    const risk = getRiskLevel(score);

    displayResult('msg-result', 'Message Analysis', msg, score, risk, warnings);
    saveScanHistory('Message', msg, score, risk.level);
  }, 600);
}

// Display Result Card
function displayResult(containerId, title, inputVal, score, risk, warnings) {
  const container = document.getElementById(containerId);
  container.classList.remove('hidden');

  let warningItems = warnings.length > 0 
    ? warnings.map(w => `<li class="${score > 60 ? 'high-severity' : ''}">${w}</li>`).join('') 
    : '<li>✅ No immediate structural security anomalies detected.</li>';

  container.innerHTML = `
    <div class="result-header">
      <div>
        <h3>${title} Result</h3>
        <p style="font-size: 0.85rem; color: var(--text-secondary); word-break: break-all;">Input: "${escapeHTML(inputVal)}"</p>
      </div>
      <span class="badge-risk ${risk.badgeClass}">${risk.emoji} ${risk.level}</span>
    </div>

    <div class="meter-container">
      <div class="meter-label">
        <span>Calculated Threat Score</span>
        <strong>${score} / 100</strong>
      </div>
      <div class="meter-track">
        <div class="meter-fill ${risk.badgeClass}" id="${containerId}-meter"></div>
      </div>
    </div>

    <h4 style="margin-bottom: 8px;">Explainable Detection Details (Why?):</h4>
    <ul class="warnings-list">
      ${warningItems}
    </ul>

    <div class="recommendation-box">
      <strong>🛡️ Safety Recommendation:</strong>
      <p style="font-size: 0.9rem; margin-top: 4px;">${risk.recommend}</p>
    </div>
  `;

  // Animate progress bar
  setTimeout(() => {
    const meter = document.getElementById(`${containerId}-meter`);
    if (meter) meter.style.width = `${score}%`;
  }, 50);
}

// Storage & History Management
function saveScanHistory(type, input, score, level) {
  const record = {
    id: Date.now(),
    type,
    preview: input.length > 40 ? input.substring(0, 40) + '...' : input,
    score,
    level,
    timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  };

  scanHistory.unshift(record);
  if (scanHistory.length > 20) scanHistory.pop(); // Keep last 20 items

  localStorage.setItem('phishguard_history', JSON.stringify(scanHistory));
  updateDashboardStats();
  renderHistoryTable();
}

function clearHistory() {
  scanHistory = [];
  localStorage.removeItem('phishguard_history');
  updateDashboardStats();
  renderHistoryTable();
}

function renderHistoryTable() {
  const tbody = document.getElementById('history-tbody');
  if (!tbody) return;

  if (scanHistory.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-secondary); padding: 20px;">No scan history recorded yet.</td></tr>`;
    return;
  }

  tbody.innerHTML = scanHistory.map(item => {
    let badgeClass = item.score <= 30 ? 'low' : (item.score <= 60 ? 'suspicious' : 'high');
    return `
      <tr>
        <td><strong>${item.type}</strong></td>
        <td><code>${escapeHTML(item.preview)}</code></td>
        <td><strong>${item.score}/100</strong></td>
        <td><span class="badge-risk ${badgeClass}" style="font-size: 0.75rem; padding: 2px 8px;">${item.level}</span></td>
        <td>${item.timestamp}</td>
      </tr>
    `;
  }).join('');
}

function updateDashboardStats() {
  const urlScans = scanHistory.filter(i => i.type === 'URL').length;
  const msgScans = scanHistory.filter(i => i.type === 'Message').length;
  const threats = scanHistory.filter(i => i.score > 30).length;
  const safeScans = scanHistory.filter(i => i.score <= 30).length;

  document.getElementById('stat-urls').innerText = urlScans;
  document.getElementById('stat-msgs').innerText = msgScans;
  document.getElementById('stat-threats').innerText = threats;
  document.getElementById('stat-safe').innerText = safeScans;
}

// Utility: HTML Escaping
function escapeHTML(str) {
  return str.replace(/[&<>'"]/g, 
    tag => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[tag] || tag)
  );
}