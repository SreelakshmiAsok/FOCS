const crypto = require('crypto');
const { readDB, writeDB } = require('../data/db.util');

class AuditLogService {
    async log(userId, action, details) {
        const db = readDB();
        const logs = db.logs || [];

        // Get the hash of the previous log entry (Hash Chaining)
        const lastLog = logs.length > 0 ? logs[logs.length - 1] : { hash: '0'.repeat(64) };

        const newLog = {
            id: crypto.randomBytes(8).toString('hex'),
            timestamp: new Date().toISOString(),
            userId,
            action,
            details,
            previousHash: lastLog.hash,
        };

        // Create SHA-256 Hash of this entry + previous hash
        const logContent = JSON.stringify({
            timestamp: newLog.timestamp,
            userId: newLog.userId,
            action: newLog.action,
            details: newLog.details,
            previousHash: newLog.previousHash
        });

        newLog.hash = crypto.createHash('sha256').update(logContent).digest('hex');

        db.logs = [...logs, newLog];
        writeDB(db);
        return newLog;
    }

    async getLogs() {
        return (readDB()).logs || [];
    }

    async verifyLogs() {
        const db = readDB();
        const logs = db.logs || [];

        for (let i = 1; i < logs.length; i++) {
            const current = logs[i];
            const previous = logs[i - 1];
            if (current.previousHash !== previous.hash) {
                return { verified: false, error: `Chain broken at log ${current.id}` };
            }
        }
        return { verified: true };
    }
}

module.exports = new AuditLogService();
