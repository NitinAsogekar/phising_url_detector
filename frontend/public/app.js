/* ==========================================================================
   PHISING_URL_DETECTOR — Unified Client-Side SOC Controller
   ========================================================================== */

const SOC = {
  API_BASE: '',

  // --- Token & Session Management ---
  getToken() {
    return localStorage.getItem('soc_jwt_token');
  },

  setSession(token, user) {
    localStorage.setItem('soc_jwt_token', token);
    localStorage.setItem('soc_user', JSON.stringify(user));
  },

  clearSession() {
    localStorage.removeItem('soc_jwt_token');
    localStorage.removeItem('soc_user');
  },

  getUser() {
    try {
      return JSON.parse(localStorage.getItem('soc_user')) || null;
    } catch (_) {
      return null;
    }
  },

  authHeaders(extra = {}) {
    const headers = { 'Content-Type': 'application/json', ...extra };
    const token = this.getToken();
    if (token) headers['Authorization'] = `Bearer ${token}`;
    return headers;
  },

  // --- Toast Notifications ---
  toast(message, isError = false) {
    let el = document.getElementById('soc-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'soc-toast';
      el.className = 'soc-toast';
      document.body.appendChild(el);
    }
    el.textContent = message;
    el.style.borderColor = isError ? '#ef4444' : '#00e5ff';
    el.classList.add('show');
    clearTimeout(this._toastTimer);
    this._toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
  },

  // --- Heuristic Threshold Settings (LocalStorage) ---
  getThresholds() {
    const defaults = {
      phishingThreshold: 60,
      suspiciousThreshold: 30,
      maxLength: 75
    };
    try {
      return { ...defaults, ...JSON.parse(localStorage.getItem('soc_thresholds') || '{}') };
    } catch (_) {
      return defaults;
    }
  },

  saveThresholds(obj) {
    localStorage.setItem('soc_thresholds', JSON.stringify(obj));
  },

  // --- Password Strength & Shannon Entropy Engine ---
  analyzePassword(password) {
    if (!password) {
      return {
        length: 0,
        charsetSize: 0,
        entropyBits: 0,
        crackTimeEstimate: 'Instant',
        strengthLabel: 'CRITICAL',
        scorePercent: 0,
        checks: { lower: false, upper: false, digit: false, symbol: false, length12: false }
      };
    }

    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasDigit = /[0-9]/.test(password);
    const hasSymbol = /[^a-zA-Z0-9]/.test(password);

    let charsetSize = 0;
    if (hasLower) charsetSize += 26;
    if (hasUpper) charsetSize += 26;
    if (hasDigit) charsetSize += 10;
    if (hasSymbol) charsetSize += 32;
    if (charsetSize === 0) charsetSize = 26;

    // Shannon entropy calculation
    const freq = {};
    for (const ch of password) {
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let shannonPerChar = 0;
    const len = password.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      shannonPerChar -= p * Math.log2(p);
    }

    const effectivePoolEntropy = len * Math.log2(charsetSize);
    const entropyBits = Number(((effectivePoolEntropy + len * shannonPerChar) / 2).toFixed(1));

    // Assume 10 billion guesses/sec offline GPU cracking rate
    const combinations = Math.pow(2, entropyBits);
    const seconds = combinations / (1e10 * 2);

    let crackTimeEstimate = 'Less than 1 second';
    if (seconds >= 31536000 * 1e6) crackTimeEstimate = `${(seconds / (31536000 * 1e6)).toFixed(1)} Million Years`;
    else if (seconds >= 31536000 * 1000) crackTimeEstimate = `${(seconds / (31536000 * 1000)).toFixed(1)} Thousand Years`;
    else if (seconds >= 31536000) crackTimeEstimate = `${(seconds / 31536000).toFixed(1)} Years`;
    else if (seconds >= 86400) crackTimeEstimate = `${Math.floor(seconds / 86400)} Days`;
    else if (seconds >= 3600) crackTimeEstimate = `${Math.floor(seconds / 3600)} Hours`;
    else if (seconds >= 60) crackTimeEstimate = `${Math.floor(seconds / 60)} Minutes`;
    else if (seconds >= 1) crackTimeEstimate = `${Math.floor(seconds)} Seconds`;

    let strengthLabel = 'CRITICAL';
    if (entropyBits >= 90) strengthLabel = 'FORTRESS';
    else if (entropyBits >= 65) strengthLabel = 'STRONG';
    else if (entropyBits >= 45) strengthLabel = 'FAIR';
    else if (entropyBits >= 28) strengthLabel = 'WEAK';

    const scorePercent = Math.min(100, Math.round((entropyBits / 100) * 100));

    return {
      length: len,
      charsetSize,
      entropyBits,
      crackTimeEstimate,
      strengthLabel,
      scorePercent,
      checks: {
        lower: hasLower,
        upper: hasUpper,
        digit: hasDigit,
        symbol: hasSymbol,
        length12: len >= 12
      }
    };
  },

  // --- CSPRNG Password & Passphrase Generator ---
  generatePassword(opts = {}) {
    const length = Math.max(8, Math.min(128, Number(opts.length) || 20));
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const digits = '0123456789';
    const symbols = '!@#$%^&*()-_=+[]{};:,.<>?';

    let pool = '';
    const guaranteed = [];
    const randByte = () => {
      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      return arr[0];
    };

    if (opts.useLower !== false) {
      pool += lower;
      guaranteed.push(lower[randByte() % lower.length]);
    }
    if (opts.useUpper !== false) {
      pool += upper;
      guaranteed.push(upper[randByte() % upper.length]);
    }
    if (opts.useDigits !== false) {
      pool += digits;
      guaranteed.push(digits[randByte() % digits.length]);
    }
    if (opts.useSymbols !== false) {
      pool += symbols;
      guaranteed.push(symbols[randByte() % symbols.length]);
    }
    if (!pool) pool = lower + upper + digits;

    const chars = [...guaranteed];
    while (chars.length < length) {
      chars.push(pool[randByte() % pool.length]);
    }

    // Fisher-Yates shuffle with CSPRNG
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randByte() % (i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
  },

  generatePassphrase(wordCount = 5, separator = '-') {
    const words = [
      'cipher', 'bastion', 'quarantine', 'packet', 'sentinel', 'vector', 'kestrel',
      'obsidian', 'telemetry', 'horizon', 'beacon', 'cobalt', 'vault', 'saffron',
      'falcon', 'matrix', 'solstice', 'timber', 'harbor', 'nexus', 'prism', 'zenith'
    ];
    const arr = new Uint32Array(wordCount);
    crypto.getRandomValues(arr);
    const chosen = [];
    for (let i = 0; i < wordCount; i++) {
      let w = words[arr[i] % words.length];
      if (i % 2 === 0) w = w.charAt(0).toUpperCase() + w.slice(1);
      chosen.push(w);
    }
    chosen.push(String((arr[0] % 89) + 10));
    return chosen.join(separator);
  },

  // --- SHA-1 Helper for K-Anonymity Breach Check ---
  async sha1Hex(str) {
    const enc = new TextEncoder().encode(str);
    const buf = await crypto.subtle.digest('SHA-1', enc);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  },

  // --- Shared Sidebar & Topbar Shell ---
  renderShell(pageTitle, activeHref) {
    const navItems = [
      {
        section: 'Command & Auth',
        links: [
          { href: 'index.html', label: 'SOC Dashboard', badge: 'LIVE' },
          { href: 'login.html', label: 'Analyst Auth', badge: 'JWT' }
        ]
      },
      {
        section: 'Credential & Breach Lab',
        links: [
          { href: 'password-checker.html', label: 'Entropy Analyzer' },
          { href: 'password-generator.html', label: 'CSPRNG Forge' },
          { href: 'breach-checker.html', label: 'K-Anon Breach Check' }
        ]
      },
      {
        section: 'Phishing & URL Triage',
        links: [
          { href: 'phishing-detector.html', label: 'URL Heuristic Scan' },
          { href: 'bulk-scanner.html', label: 'Bulk & Email Links' },
          { href: 'url-decoder.html', label: 'URL & Punycode Decoder' },
          { href: 'header-analyzer.html', label: 'Email Header Inspector' }
        ]
      },
      {
        section: 'SOC Operations & DB',
        links: [
          { href: 'threat-rules.html', label: 'Threat Rules CRUD' },
          { href: 'incident-report.html', label: 'Report Incident' },
          { href: 'incident-board.html', label: 'Incident Triage Board' },
          { href: 'history.html', label: 'Audit Logs & CSV' },
          { href: 'security-guide.html', label: 'Defense Wiki' },
          { href: 'settings.html', label: 'Thresholds & DB' }
        ]
      }
    ];

    const user = this.getUser();
    const navHtml = navItems
      .map(
        (sec) => `
      <div class="nav-section">
        <div class="nav-section-label">${sec.section}</div>
        ${sec.links
          .map((item) => {
            const isActive = activeHref === item.href ? 'active' : '';
            const badgeHtml = item.badge ? `<span class="nav-badge">${item.badge}</span>` : '';
            return `<a class="nav-link ${isActive}" href="${item.href}">${item.label}${badgeHtml}</a>`;
          })
          .join('')}
      </div>
    `
      )
      .join('');

    const sidebar = document.createElement('aside');
    sidebar.className = 'soc-sidebar';
    sidebar.id = 'soc-sidebar';
    sidebar.innerHTML = `
      <div class="brand-box">
        <div class="brand-logo">PS</div>
        <div>
          <div class="brand-title">PHISING_URL_DETECTOR</div>
          <div class="brand-sub">SOC Threat Suite v1.0</div>
        </div>
      </div>
      ${navHtml}
      <div class="sidebar-footer">
        <div class="analyst-chip">
          <div>
            <div class="analyst-name">${user ? this.escapeHtml(user.username) : 'Guest Session'}</div>
            <div class="analyst-role">${user ? this.escapeHtml(user.role) : 'Read / Scan Mode'}</div>
          </div>
          ${
            user
              ? `<button class="btn btn-sm" id="soc-logout-btn">Logout</button>`
              : `<a class="btn btn-sm" href="login.html">Login</a>`
          }
        </div>
      </div>
    `;

    const main = document.createElement('div');
    main.className = 'soc-main';

    const container = document.getElementById('page-content');
    const innerContent = container ? container.innerHTML : '';

    main.innerHTML = `
      <header class="soc-topbar">
        <div class="page-heading">
          <button class="mobile-menu-btn" id="mobile-menu-btn" aria-label="Toggle Menu">☰</button>
          <h1>${this.escapeHtml(pageTitle)}</h1>
          <span class="status-pill">● ENGINE ONLINE</span>
        </div>
        <div class="topbar-actions">
          <a class="btn btn-sm btn-primary" href="phishing-detector.html">+ Scan URL</a>
          <a class="btn btn-sm" href="incident-report.html">Report Phish</a>
        </div>
      </header>
      <main class="soc-container" id="soc-main-container">
        ${innerContent}
      </main>
    `;

    document.body.innerHTML = '';
    const layout = document.createElement('div');
    layout.className = 'soc-layout';
    layout.appendChild(sidebar);
    layout.appendChild(main);
    document.body.appendChild(layout);

    document.getElementById('mobile-menu-btn')?.addEventListener('click', () => {
      document.getElementById('soc-sidebar')?.classList.toggle('open');
    });

    document.getElementById('soc-logout-btn')?.addEventListener('click', () => {
      this.clearSession();
      this.toast('Logged out of SOC session');
      setTimeout(() => (window.location.href = 'login.html'), 500);
    });
  },

  escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  },

  badgeClass(val) {
    const v = String(val || '').toLowerCase();
    if (['safe', 'low', 'resolved'].includes(v)) return 'badge-' + v;
    if (['suspicious', 'medium', 'investigating'].includes(v)) return 'badge-' + v;
    if (['phishing', 'high', 'critical', 'open'].includes(v)) return 'badge-' + v;
    if (['contained'].includes(v)) return 'badge-contained';
    return 'badge-info';
  }
};