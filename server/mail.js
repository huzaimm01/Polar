'use strict';
// Outgoing mail for Polar v2 (password-reset links).
//
// Sends via SMTP_URL (e.g. smtps://user:pass@smtp.example.com:465) with
// MAIL_FROM as the sender. Both are optional: with no SMTP configured the
// message is logged instead, so a self-hoster can copy the reset link from
// their own server logs. Delivery failures are logged, never thrown — the
// caller always answers the same way so a failed send reveals nothing.
const nodemailer = require('nodemailer');

async function sendMail(to, subject, text) {
  const smtpUrl = process.env.SMTP_URL || '';
  if (!smtpUrl) {
    console.log(`[mail disabled] to=${to} subject=${subject}\n${text}`);
    return;
  }
  try {
    await nodemailer.createTransport(smtpUrl).sendMail({
      from: process.env.MAIL_FROM || 'Polar <no-reply@localhost>',
      to,
      subject,
      text,
    });
  } catch (err) {
    console.error('[mail] failed to send:', err.message);
  }
}

module.exports = { sendMail };
