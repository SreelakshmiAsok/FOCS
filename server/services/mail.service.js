const nodemailer = require('nodemailer');
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
require('dotenv').config();

class MailService {
    constructor() {
        this.transporter = nodemailer.createTransport({
            host: process.env.SMTP_HOST,
            port: process.env.SMTP_PORT,
            secure: process.env.SMTP_PORT == 465, // true for 465, false for other ports
            auth: {
                user: process.env.SMTP_USER,
                pass: process.env.SMTP_PASS,
            },
        });
    }

    // --- SMTP: Send OTP ---
    async sendOTP(email, otp) {
        try {
            await this.transporter.sendMail({
                from: `"PHISH-SHIELD Security" <${process.env.SMTP_USER}>`,
                to: email,
                subject: "Your Highly Secure MFA Code",
                text: `Your security code is: ${otp}.`,
                html: `<div style="font-family: sans-serif; padding: 20px; background: #0a0c10; color: #fff; border-radius: 10px; border: 1px solid #00e5ff;">
                <h2 style="color: #00e5ff;">PHISH-SHIELD Verification</h2>
                <p>Your Multi-Factor Authentication code is:</p>
                <h1 style="background: rgba(0, 229, 255, 0.1); padding: 10px; text-align: center; border-radius: 5px; color: #00e5ff;">${otp}</h1>
                <p style="font-size: 0.8rem; color: #94a3b8;">Secure Protected Session</p>
              </div>`,
            });
            return true;
        } catch (err) {
            console.error('SMTP Error:', err);
            throw new Error('Failed to send MFA email');
        }
    }

    // --- IMAP: Fetch Emails ---
    async fetchRecentEmails() {
        const client = new ImapFlow({
            host: process.env.IMAP_HOST,
            port: process.env.IMAP_PORT,
            secure: true,
            auth: {
                user: process.env.IMAP_USER,
                pass: process.env.IMAP_PASS,
            },
            logger: false
        });

        const fetchedEmails = [];
        try {
            await client.connect();
            let lock = await client.getMailboxLock('INBOX');
            try {
                // Fetch last 5 messages
                for await (let msg of client.fetch({ last: 5 }, { source: true, envelope: true })) {
                    let parsed = await simpleParser(msg.source);
                    fetchedEmails.push({
                        sender: msg.envelope.from[0].address,
                        recipient: msg.envelope.to[0].address,
                        subject: msg.envelope.subject,
                        content: parsed.text || parsed.html || 'No content',
                        date: msg.envelope.date
                    });
                }
            } finally {
                lock.release();
            }
            await client.logout();
            return fetchedEmails;
        } catch (err) {
            console.error('IMAP Error:', err);
            throw new Error('Failed to fetch emails from IMAP server');
        }
    }
}

module.exports = new MailService();
