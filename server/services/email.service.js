const cryptoService = require('../security/crypto');
const mailService = require('./mail.service');
const { readDB, writeDB } = require('../data/db.util');
const crypto = require('crypto');

class EmailService {
    async ingestEmail(sender, recipient, content, userId) {
        // 1. Base64 Encoding of content
        const base64Content = cryptoService.encodeBase64(content);

        // 2. Generate a random AES key for this email
        const aesKey = crypto.randomBytes(32).toString('hex');

        // 3. Encrypt AES Key with Server's RSA Public Key (Key Exchange Simulation)
        const encryptedAesKey = cryptoService.encryptKeyWithRSA(aesKey, cryptoService.serverPublicKey);

        // 4. Encrypt Content with AES-256-GCM
        const { encryptedData, iv, authTag } = cryptoService.encryptAES(base64Content, aesKey);

        const newEmail = {
            id: cryptoService.encodeBase64(sender + Date.now()),
            userId,
            sender,
            recipient,
            data: encryptedData, // Encrypted Base64 content
            iv,
            authTag,
            encryptedAesKey,
            ingestedAt: new Date().toISOString()
        };

        const db = readDB();
        db.emails.push(newEmail);
        writeDB(db);

        return { id: newEmail.id, status: 'Ingested & Encrypted' };
    }

    async syncFromRealInbox(userId) {
        const realEmails = await mailService.fetchRecentEmails();
        const results = [];
        for (const em of realEmails) {
            const res = await this.ingestEmail(em.sender, em.recipient, em.content, userId);
            results.push(res);
        }
        return { count: results.length, status: 'Synchronized & Secured' };
    }

    async getEmails(userId, userRole) {
        const db = readDB();
        if (userRole === 'Admin' || userRole === 'Analyst') {
            return db.emails;
        }
        return db.emails.filter(e => e.userId === userId);
    }
}


module.exports = new EmailService();
