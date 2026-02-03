const cryptoService = require('./security/crypto');
const detectionService = require('./services/detection.service');
const { readDB, writeDB } = require('./data/db.util');

async function verify() {
    console.log('--- STARTING SECURITY VERIFICATION ---');

    // 1. Test Hashing
    const pass = 'password123';
    const hash = await cryptoService.hashPassword(pass);
    const isValid = await cryptoService.verifyPassword(pass, hash);
    console.log('Hashing Valid:', isValid);

    // 2. Test AES Encryption
    const data = 'Secret Message';
    const aesKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const encrypted = cryptoService.encryptAES(data, aesKey);
    const decrypted = cryptoService.decryptAES(encrypted.encryptedData, aesKey, encrypted.iv, encrypted.authTag);
    console.log('AES Encryption Valid:', data === decrypted);

    // 3. Test RSA Key Exchange
    const encryptedKey = cryptoService.encryptKeyWithRSA(aesKey, cryptoService.serverPublicKey);
    const decryptedKey = cryptoService.decryptKeyWithRSA(encryptedKey, cryptoService.serverPrivateKey);
    console.log('RSA Key Exchange Valid:', aesKey === decryptedKey);

    // 4. Test Digital Signatures
    const report = { id: 1, result: 'PHISHING' };
    const signature = cryptoService.signData(JSON.stringify(report));
    const sigValid = cryptoService.verifySignature(JSON.stringify(report), signature);
    console.log('Digital Signature Valid:', sigValid);

    // 5. Test Signature Tampering
    const tamperedReport = { id: 1, result: 'SAFE' };
    const sigInvalid = cryptoService.verifySignature(JSON.stringify(tamperedReport), signature);
    console.log('Signature Tampering Detection Valid:', sigInvalid === false);

    console.log('--- VERIFICATION COMPLETE ---');
}

verify();
