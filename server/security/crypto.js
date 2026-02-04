const crypto = require('crypto');
const bcrypt = require('bcrypt');

class CryptoService {
    constructor() {
        const path = require('path');
        const fs = require('fs');
        const KEY_PATH = path.join(__dirname, '../data/keys.json');

        if (fs.existsSync(KEY_PATH)) {
            const keys = JSON.parse(fs.readFileSync(KEY_PATH, 'utf8'));
            this.serverPublicKey = keys.publicKey;
            this.serverPrivateKey = keys.privateKey;
        } else {
            console.log("Generating New System RSA Keys...");
            const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
                modulusLength: 2048,
                publicKeyEncoding: { type: 'spki', format: 'pem' },
                privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
            });
            this.serverPublicKey = publicKey;
            this.serverPrivateKey = privateKey;

            // Persist the keys
            fs.writeFileSync(KEY_PATH, JSON.stringify({ publicKey, privateKey }, null, 2), 'utf8');
            console.log("System RSA Keys Persisted Successfully.");
        }
    }

    // --- HASHING ---
    async hashPassword(password) {
        const saltRounds = 10;
        return await bcrypt.hash(password, saltRounds);
    }

    async verifyPassword(password, hash) {
        return await bcrypt.compare(password, hash);
    }

    // --- AES ENCRYPTION (Data at Rest) ---
    encryptAES(data, key) {
        const iv = crypto.randomBytes(16);
        const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv);
        let encrypted = cipher.update(data, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        const authTag = cipher.getAuthTag().toString('hex');
        return {
            encryptedData: encrypted,
            iv: iv.toString('hex'),
            authTag: authTag
        };
    }

    decryptAES(encryptedData, key, iv, authTag) {
        const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), Buffer.from(iv, 'hex'));
        decipher.setAuthTag(Buffer.from(authTag, 'hex'));
        let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    }

    // --- RSA KEY EXCHANGE (Hybrid Encryption) ---
    encryptKeyWithRSA(aesKey, publicKey) {
        return crypto.publicEncrypt(publicKey, Buffer.from(aesKey, 'hex')).toString('base64');
    }

    decryptKeyWithRSA(encryptedAesKey, privateKey) {
        return crypto.privateDecrypt(privateKey, Buffer.from(encryptedAesKey, 'base64')).toString('hex');
    }

    // --- DIGITAL SIGNATURES ---
    signData(data) {
        const sign = crypto.createSign('SHA256');
        sign.update(data);
        sign.end();
        return sign.sign(this.serverPrivateKey, 'base64');
    }

    verifySignature(data, signature) {
        const verify = crypto.createVerify('SHA256');
        verify.update(data);
        verify.end();
        return verify.verify(this.serverPublicKey, signature, 'base64');
    }

    // --- ENCODING ---
    encodeBase64(data) {
        return Buffer.from(data).toString('base64');
    }

    decodeBase64(data) {
        return Buffer.from(data, 'base64').toString('utf8');
    }

    rotateKeys() {
        const path = require('path');
        const fs = require('fs');
        const KEY_PATH = path.join(__dirname, '../data/keys.json');

        console.log("Rotating System RSA Keys...");
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        });

        this.serverPublicKey = publicKey;
        this.serverPrivateKey = privateKey;

        // Persist the new keys
        fs.writeFileSync(KEY_PATH, JSON.stringify({ publicKey, privateKey }, null, 2), 'utf8');
        console.log("New System RSA Keys Persisted Successfully.");
        return publicKey;
    }
}

module.exports = new CryptoService();
