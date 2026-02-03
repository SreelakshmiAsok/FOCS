const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const authService = require('./security/auth');
const emailService = require('./services/email.service');
const detectionService = require('./services/detection.service');
const rbac = require('./middleware/rbac');
const auditService = require('./services/audit.service');
const cryptoService = require('./security/crypto');

// --- AUTHENTICATION ROUTES ---

app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, password, role, email } = req.body;
        const result = await authService.register(username, password, role, email);
        res.status(201).json(result);
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        const result = await authService.login(username, password);
        res.json(result);
    } catch (err) {
        console.error('Login error:', err);
        await auditService.log('SYSTEM', 'LOGIN_FAILED', `Failed attempt for user: ${req.body.username}`);
        res.status(401).json({ error: err.message });
    }
});

app.post('/api/auth/verify-mfa', async (req, res) => {
    try {
        const { userId, otp } = req.body;
        console.log(`Verify-MFA Route Hit: userId=${userId}, otp=${otp}`);
        const result = await authService.verifyMFA(userId, otp);
        res.json(result);
    } catch (err) {
        console.error(`Verify-MFA Error: ${err.message}`);
        res.status(401).json({ error: err.message });
    }
});

// --- EMAIL ROUTES ---

app.post('/api/emails/sync', rbac('emails', 'scanOwn'), async (req, res) => {
    try {
        const result = await emailService.syncFromRealInbox(req.user.id);
        res.json(result);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/emails/ingest', rbac('emails', 'scanOwn'), async (req, res) => {
    try {
        const { sender, recipient, content } = req.body;
        const result = await emailService.ingestEmail(sender, recipient, content, req.user.id);
        await auditService.log(req.user.id, 'INGEST_EMAIL', `Email ingested from ${sender}`);
        res.status(201).json(result);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/emails', rbac('emails', 'viewOwn'), async (req, res) => {
    try {
        const emails = await emailService.getEmails(req.user.id, req.user.role);
        res.json(emails);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// --- DETECTION ROUTES ---

app.post('/api/detection/scan/:emailId', rbac('emails', 'scanOwn'), async (req, res) => {
    try {
        const result = await detectionService.scanEmail(req.params.emailId);
        res.json(result);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/reports', rbac('reports', 'viewOwn'), (req, res) => {
    const { readDB } = require('./data/db.util');
    const db = readDB();
    const reports = req.user.role === 'User'
        ? db.reports.filter(r => db.emails.find(e => e.id === r.emailId && e.userId === req.user.id))
        : db.reports;
    res.json(reports);
});

app.post('/api/emails/quarantine/:id', rbac('emails', 'quarantine'), async (req, res) => {
    try {
        const { readDB, writeDB } = require('./data/db.util');
        const db = readDB();
        const email = db.emails.find(e => e.id === req.params.id);
        if (email) {
            email.status = 'QUARANTINED';
            writeDB(db);
            await auditService.log(req.user.id, 'QUARANTINE_ACTION', `Email ${req.params.id} moved to quarantine`);
            res.json({ message: 'Email Quarantined Securely' });
        } else {
            res.status(404).json({ error: 'Email not found' });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/logs', rbac('logs', 'view'), async (req, res) => {
    try {
        const logs = await auditService.getLogs();
        const integrity = await auditService.verifyLogs();
        res.json({ logs, integrity });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/system/key', rbac('system', 'manageKeys'), (req, res) => {
    res.json({ publicKey: cryptoService.serverPublicKey });
});

// Basic Health Check
app.get('/health', (req, res) => {
    res.json({ status: 'Platform Secure', timestamp: new Date().toISOString() });
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
