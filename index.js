require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Mongoose Models
const User = require('./models/User');
const UrlScan = require('./models/UrlScan');
const AuditLog = require('./models/AuditLog');
const ThreatRule = require('./models/ThreatRule');
const IncidentReport = require('./models/IncidentReport');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'phising_url_detector_secret_key';

// Middleware
app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, '..', 'frontend')));

// Database Connection
mongoose
  .connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/phising_url_detector')
  .then(() => {
    console.log('[DB] Connected to MongoDB (phising_url_detector)');
    seedDefaultRules();
  })
  .catch((err) => console.error('[DB ERROR]', err.message));

// Seed baseline threat rules if empty
async function seedDefaultRules() {
  try {
    const count = await ThreatRule.countDocuments();
    if (count === 0) {
      await ThreatRule.insertMany([
        { type: 'keyword', value: 'login-verify', severity: 'HIGH', notes: 'Common credential harvesting path' },
        { type: 'keyword', value: 'update-billing', severity: 'HIGH', notes: 'Financial phishing lure' },
        { type: 'tld', value: '.tk', severity: 'MEDIUM', notes: 'High-abuse free TLD' },
        { type: 'tld', value: '.xyz', severity: 'LOW', notes: 'Frequently used in disposable phishing domains' },
        { type: 'domain', value: 'paypa1-security.com', severity: 'CRITICAL', notes: 'Known PayPal typosquatting domain' }
      ]);
      console.log('[SEED] Default SOC Threat Rules initialized');
    }
  } catch (err) {
    console.error('[SEED ERROR]', err.message);
  }
}

// JWT Authentication Middleware
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (_) {
    res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

// Optional Auth (attaches user if logged in, allows guest scans)
function optionalAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    try {
      req.user = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
    } catch (_) {}
  }
  next();
}

// ==========================================
// HEURISTIC PHISHING DETECTION ENGINE
// ==========================================
async function analyzeUrlHeuristics(rawUrl, customThresholds = {}) {
  let targetUrl = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(targetUrl)) {
    targetUrl = 'http://' + targetUrl;
  }

  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch (_) {
    return {
      valid: false,
      error: 'Malformed URL structure'
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const fullUrl = parsed.href.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  let riskScore = 0;
  const indicators = [];

  // 1. Protocol Check
  if (parsed.protocol === 'http:') {
    riskScore += 15;
    indicators.push({ rule: 'Insecure Protocol (HTTP)', weight: 15, detail: 'Connection lacks TLS/SSL encryption.' });
  }

  // 2. IP Address as Hostname
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (ipv4Regex.test(hostname)) {
    riskScore += 35;
    indicators.push({ rule: 'Raw IP Hostname', weight: 35, detail: 'URL uses a direct IP address instead of a registered domain.' });
  }

  // 3. Punycode / IDN Homograph Attack
  if (hostname.includes('xn--')) {
    riskScore += 30;
    indicators.push({ rule: 'Punycode / IDN Domain', weight: 30, detail: 'Potential homograph spoofing attack detected (xn--).' });
  }

  // 4. "@" Symbol Credential Masking
  if (fullUrl.includes('@')) {
    riskScore += 35;
    indicators.push({ rule: 'URL @ Symbol Trick', weight: 35, detail: 'Everything before "@" is ignored by browsers, masking the true destination.' });
  }

  // 5. Excessive Subdomains
  const subdomainCount = hostname.split('.').length - 2;
  if (subdomainCount >= 3) {
    riskScore += 20;
    indicators.push({ rule: 'Excessive Subdomains', weight: 20, detail: `Detected ${subdomainCount} subdomain levels (often used to hide true root domain).` });
  }

  // 6. URL Length Heuristic
  const maxLen = Number(customThresholds.maxLength) || 75;
  if (fullUrl.length > maxLen) {
    riskScore += 15;
    indicators.push({ rule: 'Abnormally Long URL', weight: 15, detail: `Length (${fullUrl.length} chars) exceeds threshold (${maxLen}).` });
  }

  // 7. Brand Impersonation / Typosquatting Keywords
  const targetedBrands = [
    'paypal', 'microsoft', 'apple', 'google', 'amazon', 'netflix',
    'bank', 'chase', 'wellsfargo', 'binance', 'coinbase', 'office365'
  ];
  const authKeywords = [
    'login', 'signin', 'verify', 'secure', 'account',
    'update', 'wallet', 'suspend', 'confirm', 'password'
  ];

  const matchedBrand = targetedBrands.find((b) => hostname.includes(b) || pathname.includes(b));
  const matchedAuth = authKeywords.find((k) => fullUrl.includes(k));

  if (matchedBrand && matchedAuth) {
    riskScore += 25;
    indicators.push({
      rule: 'Brand + Credential Lure',
      weight: 25,
      detail: `Combines brand "${matchedBrand}" with sensitive action "${matchedAuth}".`
    });
  } else if (matchedAuth) {
    riskScore += 10;
    indicators.push({
      rule: 'Sensitive Action Keyword',
      weight: 10,
      detail: `Contains authentication/account lure keyword "${matchedAuth}".`
    });
  }

  // 8. Hyphen Abuse in Domain
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    riskScore += 15;
    indicators.push({
      rule: 'Multiple Domain Hyphens',
      weight: 15,
      detail: `Domain contains ${hyphenCount} hyphens, common in spoofed domains.`
    });
  }

  // 9. Custom SOC Threat Rules from Database
  const activeRules = await ThreatRule.find({ active: true });
  for (const rule of activeRules) {
    const val = rule.value.toLowerCase();
    let matched = false;
    if (rule.type === 'domain' && (hostname === val || hostname.endsWith('.' + val))) matched = true;
    if (rule.type === 'tld' && hostname.endsWith(val)) matched = true;
    if (rule.type === 'keyword' && fullUrl.includes(val)) matched = true;

    if (matched) {
      const weight =
        rule.severity === 'CRITICAL' ? 50 :
        rule.severity === 'HIGH' ? 30 :
        rule.severity === 'MEDIUM' ? 20 : 10;
      riskScore += weight;
      indicators.push({
        rule: `SOC Custom Rule (${rule.type.toUpperCase()})`,
        weight,
        detail: `Matched blacklisted ${rule.type}: "${rule.value}" — ${rule.notes || 'Flagged by SOC'}`
      });
    }
  }

  riskScore = Math.min(riskScore, 100);
  const phishingThreshold = Number(customThresholds.phishingThreshold) || 60;
  const suspiciousThreshold = Number(customThresholds.suspiciousThreshold) || 30;

  let verdict = 'SAFE';
  if (riskScore >= phishingThreshold) verdict = 'PHISHING';
  else if (riskScore >= suspiciousThreshold) verdict = 'SUSPICIOUS';

  return {
    valid: true,
    url: parsed.href,
    hostname,
    protocol: parsed.protocol,
    riskScore,
    verdict,
    indicators
  };
}

// ==========================================
// 1. AUTHENTICATION ROUTES
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, role } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'All fields are required.' });
    }
    const existing = await User.findOne({ $or: [{ email: email.toLowerCase() }, { username }] });
    if (existing) {
      return res.status(400).json({ error: 'Username or email already registered.' });
    }
    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);

    const user = await User.create({
      username,
      email,
      passwordHash,
      role: role || 'SOC Analyst'
    });

    const token = jwt.sign(
      { id: user._id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'Analyst account created',
      token,
      user: { id: user._id, username: user.username, email: user.email, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed: ' + err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

    const isMatch = await bcrypt.compare(password, user.passwordHash);
    if (!isMatch) return res.status(401).json({ error: 'Invalid credentials.' });

    const token = jwt.sign(
      { id: user._id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      token,
      user: { id: user._id, username: user.username, email: user.email, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed: ' + err.message });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-passwordHash');
    if (!user) return res.status(404).json({ error: 'User not found.' });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 2. PHISHING URL SCANNING ROUTES
// ==========================================
app.post('/api/scan/url', optionalAuth, async (req, res) => {
  try {
    const { url, thresholds } = req.body;
    if (!url) return res.status(400).json({ error: 'URL is required.' });

    const analysis = await analyzeUrlHeuristics(url, thresholds);
    if (!analysis.valid) return res.status(400).json({ error: analysis.error });

    const scanRecord = await UrlScan.create({
      url: analysis.url,
      hostname: analysis.hostname,
      riskScore: analysis.riskScore,
      verdict: analysis.verdict,
      indicators: analysis.indicators,
      scannedBy: req.user ? req.user.username : 'Guest Analyst'
    });

    res.json({ scan: scanRecord, analysis });
  } catch (err) {
    res.status(500).json({ error: 'Scan error: ' + err.message });
  }
});

app.post('/api/scan/bulk', optionalAuth, async (req, res) => {
  try {
    const { urls, thresholds } = req.body;
    if (!Array.isArray(urls) || urls.length === 0) {
      return res.status(400).json({ error: 'Provide an array of URLs.' });
    }

    const uniqueUrls = [...new Set(urls.map((u) => String(u).trim()).filter(Boolean))].slice(0, 50);
    const results = [];

    for (const u of uniqueUrls) {
      const analysis = await analyzeUrlHeuristics(u, thresholds);
      if (analysis.valid) {
        const saved = await UrlScan.create({
          url: analysis.url,
          hostname: analysis.hostname,
          riskScore: analysis.riskScore,
          verdict: analysis.verdict,
          indicators: analysis.indicators,
          scannedBy: req.user ? req.user.username : 'Bulk Scanner'
        });
        results.push(saved);
      } else {
        results.push({
          url: u,
          verdict: 'INVALID',
          riskScore: 0,
          indicators: [{ rule: 'Parse Error', detail: analysis.error }]
        });
      }
    }

    res.json({ count: results.length, results });
  } catch (err) {
    res.status(500).json({ error: 'Bulk scan error: ' + err.message });
  }
});

app.get('/api/scans', async (req, res) => {
  try {
    const scans = await UrlScan.find().sort({ createdAt: -1 }).limit(200);
    res.json({ scans });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 3. PASSWORD AUDIT LOGS (ANONYMIZED)
// ==========================================
app.post('/api/audits', optionalAuth, async (req, res) => {
  try {
    const { length, entropyBits, crackTimeEstimate, strengthLabel, breachedCount } = req.body;
    const log = await AuditLog.create({
      length,
      entropyBits,
      crackTimeEstimate,
      strengthLabel,
      breachedCount: breachedCount || 0,
      auditedBy: req.user ? req.user.username : 'Anonymous'
    });
    res.status(201).json({ log });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/audits', async (req, res) => {
  try {
    const logs = await AuditLog.find().sort({ createdAt: -1 }).limit(100);
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 4. THREAT RULES CRUD
// ==========================================
app.get('/api/rules', async (req, res) => {
  try {
    const rules = await ThreatRule.find().sort({ createdAt: -1 });
    res.json({ rules });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/rules', optionalAuth, async (req, res) => {
  try {
    const { type, value, severity, notes } = req.body;
    if (!type || !value) return res.status(400).json({ error: 'Type and value are required.' });
    const rule = await ThreatRule.create({
      type,
      value: String(value).trim().toLowerCase(),
      severity: severity || 'HIGH',
      notes: notes || '',
      createdBy: req.user ? req.user.username : 'SOC Analyst'
    });
    res.status(201).json({ rule });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/rules/:id/toggle', async (req, res) => {
  try {
    const rule = await ThreatRule.findById(req.params.id);
    if (!rule) return res.status(404).json({ error: 'Rule not found' });
    rule.active = !rule.active;
    await rule.save();
    res.json({ rule });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/rules/:id', async (req, res) => {
  try {
    await ThreatRule.findByIdAndDelete(req.params.id);
    res.json({ message: 'Rule deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 5. INCIDENT REPORTS & TRIAGE BOARD
// ==========================================
app.get('/api/incidents', async (req, res) => {
  try {
    const incidents = await IncidentReport.find().sort({ createdAt: -1 });
    res.json({ incidents });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/incidents', optionalAuth, async (req, res) => {
  try {
    const { title, suspiciousUrl, senderEmail, severity, description } = req.body;
    if (!title || !suspiciousUrl) {
      return res.status(400).json({ error: 'Title and suspicious URL are required.' });
    }
    const ticketId = 'INC-' + Math.floor(100000 + Math.random() * 900000);
    const incident = await IncidentReport.create({
      ticketId,
      title,
      suspiciousUrl,
      senderEmail: senderEmail || 'Unknown',
      severity: severity || 'MEDIUM',
      description: description || '',
      reportedBy: req.user ? req.user.username : 'External Reporter'
    });
    res.status(201).json({ incident });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/incidents/:id', optionalAuth, async (req, res) => {
  try {
    const { status, socNotes, severity } = req.body;
    const update = {};
    if (status) update.status = status;
    if (severity) update.severity = severity;
    if (socNotes !== undefined) update.socNotes = socNotes;
    if (req.user) update.assignedTo = req.user.username;

    const incident = await IncidentReport.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!incident) return res.status(404).json({ error: 'Incident not found' });
    res.json({ incident });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 6. DASHBOARD STATS & DB MAINTENANCE
// ==========================================
app.get('/api/dashboard/stats', async (req, res) => {
  try {
    const totalScans = await UrlScan.countDocuments();
    const phishingCount = await UrlScan.countDocuments({ verdict: 'PHISHING' });
    const suspiciousCount = await UrlScan.countDocuments({ verdict: 'SUSPICIOUS' });
    const safeCount = await UrlScan.countDocuments({ verdict: 'SAFE' });
    const openIncidents = await IncidentReport.countDocuments({ status: { $ne: 'RESOLVED' } });
    const activeRules = await ThreatRule.countDocuments({ active: true });
    const recentScans = await UrlScan.find().sort({ createdAt: -1 }).limit(8);
    const recentIncidents = await IncidentReport.find().sort({ createdAt: -1 }).limit(5);

    res.json({
      metrics: {
        totalScans,
        phishingCount,
        suspiciousCount,
        safeCount,
        openIncidents,
        activeRules
      },
      recentScans,
      recentIncidents
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/maintenance/purge', async (req, res) => {
  try {
    const { target } = req.body;
    if (target === 'scans') await UrlScan.deleteMany({});
    else if (target === 'audits') await AuditLog.deleteMany({});
    else if (target === 'incidents') await IncidentReport.deleteMany({});
    else return res.status(400).json({ error: 'Invalid purge target.' });

    res.json({ message: `Purged collection: ${target}` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Fallback to index.html (compatible with both Express 4 and Express 5)
app.use((req, res) => {
  res.sendFile(path.join(__dirname, '..', 'frontend', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`[SERVER] phising_url_detector running on http://localhost:${PORT}`);
});