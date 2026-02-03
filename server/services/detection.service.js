const cryptoService = require('../security/crypto');
const { readDB, writeDB } = require('../data/db.util');

class DetectionService {
    async scanEmail(emailId, adminRole = false) {
        const db = readDB();
        const email = db.emails.find(e => e.id === emailId);
        if (!email) throw new Error('Email not found');

        // 1. Decrypt AES Key using RSA Private Key (In a real app, this happens in a secure enclave)
        const aesKey = cryptoService.decryptKeyWithRSA(email.encryptedAesKey, cryptoService.serverPrivateKey);

        // 2. Decrypt Email Content using AES-256-GCM
        const decryptedContent = cryptoService.decryptAES(email.data, aesKey, email.iv, email.authTag);

        // 3. Advanced Phishing Detection Logic
        const findings = [];
        let score = 0;

        // Ruleset A: Highly suspicious keywords (Social Engineering)
        const criticalKeywords = ['password', 'bank', 'login', 'security', 'identity', 'verification', 'unauthorized', 'urgent', 'immediately'];
        const socialKeywords = ['action required', 'unusual activity', 'gift card', 'account locked', 'frozen', 'suspicious login'];

        const lowerContent = decryptedContent.toLowerCase();

        criticalKeywords.forEach(word => {
            if (lowerContent.includes(word)) {
                score += 25;
                findings.push(`Critical keyword detected: "${word}"`);
            }
        });

        socialKeywords.forEach(phrase => {
            if (lowerContent.includes(phrase)) {
                score += 30;
                findings.push(`Social engineering pattern found: "${phrase}"`);
            }
        });

        // Ruleset B: Urgent Punctuation & Links
        if (decryptedContent.includes('!!!')) {
            score += 20;
            findings.push('Excessive urgent punctuation ("!!!") detected');
        }

        if (decryptedContent.match(/https?:\/\/[^\s]+/)) {
            score += 35;
            findings.push('External link found in potentially sensitive context');
        }

        const isPhishing = score >= 30; // LOWERED THRESHOLD: Any critical keyword + link, or phrases, will trigger
        const confidence = Math.min(score, 100);

        const reportData = {
            emailId: email.id,
            sender: email.sender,
            result: isPhishing ? 'PHISHING' : 'SAFE',
            confidence: `${confidence}%`,
            detectedAt: new Date().toISOString(),
            findings: findings.length > 0 ? findings : ['No clear threats detected']
        };

        // 4. Digital Signature for Integrity & Authenticity
        const reportString = JSON.stringify(reportData);
        const signature = cryptoService.signData(reportString);

        const signedReport = {
            ...reportData,
            signature,
            signatureVerified: true // Set to true by default on creation
        };

        db.reports.push(signedReport);
        writeDB(db);

        return signedReport;
    }

    verifyReport(report) {
        const { signature, signatureVerified, ...reportData } = report;
        const reportString = JSON.stringify(reportData);
        return cryptoService.verifySignature(reportString, signature);
    }
}

module.exports = new DetectionService();
