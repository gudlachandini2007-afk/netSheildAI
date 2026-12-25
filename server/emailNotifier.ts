import fs from 'fs';
import path from 'path';
import nodemailer from 'nodemailer';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const ALERTS_PATH = path.join(DATA_DIR, 'email_alerts.json');

export interface EmailAlert {
  id: string;
  incidentId: string;
  recipient: string;
  subject: string;
  body: string;
  status: 'Sent (SMTP)' | 'Local Outbox';
  createdAt: string;
}

function readAlerts(): EmailAlert[] {
  try {
    if (fs.existsSync(ALERTS_PATH)) {
      return JSON.parse(fs.readFileSync(ALERTS_PATH, 'utf-8'));
    }
  } catch {
    // Keep an empty outbox if the file is unreadable.
  }
  return [];
}

function saveAlerts(alerts: EmailAlert[]): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(ALERTS_PATH, JSON.stringify(alerts, null, 2), 'utf-8');
}

export async function sendSecurityEmail(input: {
  recipient: string;
  incidentId: string;
  subject: string;
  body: string;
}): Promise<EmailAlert> {
  let status: EmailAlert['status'] = 'Local Outbox';
  const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);

  if (smtpConfigured) {
    try {
      const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT) || 587,
        secure: process.env.SMTP_SECURE === 'true',
        auth: {
          user: process.env.SMTP_USER,
          pass: process.env.SMTP_PASS,
        },
      });
      await transporter.sendMail({
        from: process.env.SMTP_FROM || process.env.SMTP_USER,
        to: input.recipient,
        subject: input.subject,
        text: input.body,
      });
      status = 'Sent (SMTP)';
    } catch {
      status = 'Local Outbox';
    }
  }

  const alert: EmailAlert = {
    id: `eml-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    incidentId: input.incidentId,
    recipient: input.recipient,
    subject: input.subject,
    body: input.body,
    status,
    createdAt: new Date().toISOString(),
  };
  const alerts = readAlerts();
  alerts.unshift(alert);
  saveAlerts(alerts.slice(0, 200));
  return alert;
}

export function getEmailAlerts(): EmailAlert[] {
  return readAlerts();
}
