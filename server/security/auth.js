const jwt = require('jsonwebtoken');
const cryptoService = require('./crypto');
const mailService = require('../services/mail.service');
const auditService = require('../services/audit.service');
const { readDB, writeDB } = require('../data/db.util');

const JWT_SECRET = process.env.JWT_SECRET || 'supersecret_security_key';

class AuthService {
    async register(username, password, role = 'User', email = '') {
        const db = readDB();
        if (db.users.find(u => u.username === username)) {
            throw new Error('User already exists');
        }

        const hashedPassword = await cryptoService.hashPassword(password);
        const newUser = {
            id: cryptoService.encodeBase64(username + Date.now()),
            username,
            email, // User's real email for OTP
            password: hashedPassword,
            role, // 'User', 'Analyst', 'Admin'
            mfaSecret: Math.floor(100000 + Math.random() * 900000).toString() // Dynamic 6-digit OTP
        };

        db.users.push(newUser);
        writeDB(db);
        return { username, role };
    }

    async login(username, password) {
        const db = readDB();
        const user = db.users.find(u => u.username === username);
        if (!user) throw new Error('Invalid credentials');

        const isValid = await cryptoService.verifyPassword(password, user.password);
        if (!isValid) throw new Error('Invalid credentials');

        // Generate new OTP and send via real SMTP
        user.mfaSecret = Math.floor(100000 + Math.random() * 900000).toString();
        writeDB(db);

        if (user.email) {
            console.log(`Sending MFA OTP to ${user.email}...`);
            await mailService.sendOTP(user.email, user.mfaSecret);
            console.log('OTP sent successfully.');
        } else {
            console.warn(`User ${user.username} has no email address configured. OTP will not be sent.`);
        }

        // Return partial success - needs MFA
        return {
            requiresMFA: true,
            userId: user.id,
            username: user.username,
            targetEmail: user.email ? (user.email.substring(0, 3) + '***' + user.email.split('@')[1]) : 'Mock Device'
        };
    }

    async verifyMFA(userId, otp) {
        const db = readDB();
        const user = db.users.find(u => u.id === userId);
        if (!user) {
            console.error(`MFA Failure: User ID ${userId} not found in database.`);
            throw new Error('User not found');
        }

        console.log(`MFA Attempt for ${user.username}: Received [${otp}], Expected [${user.mfaSecret}]`);

        const sanitizedInput = (otp || '').toString().trim();
        const storedSecret = (user.mfaSecret || '').toString().trim();

        if (sanitizedInput !== storedSecret) {
            console.warn(`MFA Mismatch for ${user.username}. Input: "${sanitizedInput}", Stored: "${storedSecret}"`);
            throw new Error('Invalid MFA token');
        }

        console.log(`MFA Success for ${user.username}`);
        await auditService.log(user.id, 'LOGIN_SUCCESS', `User ${user.username} successfully authenticated via MFA`);

        // Generate JWT after successful MFA
        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET,
            { expiresIn: '1h' }
        );

        return { token, user: { id: user.id, username: user.username, role: user.role } };
    }
}

module.exports = new AuthService();
