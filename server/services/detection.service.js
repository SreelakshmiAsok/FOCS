const cryptoService = require('../security/crypto');
const { readDB, writeDB } = require('../data/db.util');

class DetectionService {
    async scanEmail(emailId, adminRole = false) {
        console.log(`Starting scan for Email ID: ${emailId}`);
        const db = readDB();
        const email = db.emails.find(e => e.id === emailId);
        if (!email) {
            console.error(`Scan Error: Email ${emailId} not found in database.`);
            throw new Error('Email not found in database');
        }

        try {
            console.log(`RSA Decrypting key for email...`);
            const aesKey = cryptoService.decryptKeyWithRSA(email.encryptedAesKey, cryptoService.serverPrivateKey);
            console.log(`RSA Decryption Successful.`);

            console.log(`AES Decrypting content...`);
            let decryptedContent = cryptoService.decryptAES(email.data, aesKey, email.iv, email.authTag);
            console.log(`AES Decryption Successful.`);

            // IMPORTANT: Decode Base64 to get actual content
            decryptedContent = cryptoService.decodeBase64(decryptedContent);
            console.log(`Content decoded from Base64.`);

            // 3. Advanced Phishing Detection Logic
            const findings = [];
            let score = 0;

            const lowerContent = decryptedContent.toLowerCase();

            // Ruleset A: Critical keywords
            const criticalKeywords = ['password', 'bank', 'login', 'security', 'identity', 'verification', 'unauthorized', 'urgent', 'immediately'];
            criticalKeywords.forEach(word => {
                if (lowerContent.includes(word)) {
                    score += 25;
                    findings.push(`Critical keyword detected: "${word}"`);
                }
            });

            // Ruleset B: Social engineering patterns
            const socialKeywords = ['action required', 'unusual activity', 'gift card', 'account locked', 'frozen', 'suspicious login'];
            socialKeywords.forEach(phrase => {
                if (lowerContent.includes(phrase)) {
                    score += 30;
                    findings.push(`Social engineering pattern found: "${phrase}"`);
                }
            });

            // Ruleset C: Urgent punctuation
            if (decryptedContent.includes('!!!')) {
                score += 20;
                findings.push('Excessive urgent punctuation ("!!!") detected');
            }

            // Ruleset D: External links
            if (decryptedContent.match(/https?:\/\/[^\s]+/)) {
                score += 35;
                findings.push('External link found in potentially sensitive context');
            }

            // Ruleset E: Suspicious attachments
            const dangerousExtensions = ['.exe', '.dll', '.bat', '.cmd', '.scr', '.vbs', '.js', '.zip', '.rar'];
            const doubleExtensionPattern = /\.\w+\.\w+/g;
            
            if (email.attachments && email.attachments.length > 0) {
                email.attachments.forEach(attachment => {
                    const attachmentLower = attachment.toLowerCase();
                    dangerousExtensions.forEach(ext => {
                        if (attachmentLower.includes(ext)) {
                            score += 40;
                            findings.push(`Dangerous attachment detected: ${attachment}`);
                        }
                    });
                    if (attachmentLower.match(doubleExtensionPattern)) {
                        score += 35;
                        findings.push(`Suspicious double extension detected: ${attachment}`);
                    }
                });
            }

            // Ruleset F: Business Email Compromise (BEC)
            const becKeywords = ['wire transfer', 'urgent payment', 'quick favor', 'process payment', 'bank account', 'financial request', 'transfer funds'];
            const becUrgency = ['urgently', 'today', 'asap', 'immediately', 'need this done', 'in a meeting'];
            
            const hasBecKeyword = becKeywords.some(keyword => lowerContent.includes(keyword));
            const hasUrgency = becUrgency.some(phrase => lowerContent.includes(phrase));
            
            if (hasBecKeyword && hasUrgency) {
                score += 45;
                findings.push('Business Email Compromise (BEC) pattern detected: urgent financial request');
            }

            // Ruleset G: Financial account indicators
            if (lowerContent.includes('account') && (lowerContent.includes('beneficiary') || lowerContent.includes('transfer') || lowerContent.includes('wire'))) {
                score += 40;
                findings.push('Suspicious financial account request detected');
            }

            // Ruleset H: CEO/Executive impersonation
            if ((lowerContent.includes('ceo') || lowerContent.includes('executive') || lowerContent.includes('manager')) && (hasUrgency || hasBecKeyword)) {
                score += 35;
                findings.push('Potential executive impersonation with urgent request');
            }

            const isPhishing = score >= 30;
            const confidence = Math.min(score, 100);

            const reportData = {
                emailId: email.id,
                sender: email.sender,
                result: isPhishing ? 'RISK' : 'SAFE',
                confidence: `${confidence}%`,
                detectedAt: new Date().toISOString(),
                findings: findings.length > 0 ? findings : ['No clear threats detected']
            };

            const reportString = JSON.stringify(reportData);
            const signature = cryptoService.signData(reportString);

            const signedReport = {
                ...reportData,
                signature,
                signatureVerified: true
            };

            db.reports.push(signedReport);
            writeDB(db);

            return signedReport;
        } catch (err) {
            console.error(`Decryption Error: ${err.message}`);
            throw new Error(`Encryption Error: Data may be from before the persistent key update. Please Dump and Ingest fresh sample.`);
        }
    }

    verifyReport(report) {
        const { signature, signatureVerified, ...reportData } = report;
        const reportString = JSON.stringify(reportData);
        return cryptoService.verifySignature(reportString, signature);
    }
}

module.exports = new DetectionService();