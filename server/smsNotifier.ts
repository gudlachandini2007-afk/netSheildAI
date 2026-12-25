import fs from 'fs';
import path from 'path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const ALERTS_PATH = path.join(DATA_DIR, 'sms_alerts.json');
const SENDER = process.env.SMS_SENDER_NUMBER || '8688700680';

export interface SmsAlert {
  id: string;
  incidentId: string;
  sender: string;
  recipient: string;
  message: string;
  status: 'Sent (SMS Gateway)' | 'Local Outbox';
  createdAt: string;
}

function readAlerts(): SmsAlert[] {
  try {
    if (fs.existsSync(ALERTS_PATH)) {
      return JSON.parse(fs.readFileSync(ALERTS_PATH, 'utf-8'));
    }
  } catch {
    // Keep an empty outbox if the file is unreadable.
  }
  return [];
}

function saveAlerts(alerts: SmsAlert[]): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(ALERTS_PATH, JSON.stringify(alerts, null, 2), 'utf-8');
}

export async function sendSecuritySms(input: {
  recipient: string;
  incidentId: string;
  message: string;
}): Promise<SmsAlert> {
  let status: SmsAlert['status'] = 'Local Outbox';
  const provider = (process.env.SMS_PROVIDER || '').toLowerCase();

  try {
    if (provider === 'twilio' &&
        process.env.TWILIO_ACCOUNT_SID && process.env.SMS_AUTH_TOKEN) {
      const auth = Buffer.from(
        `${process.env.TWILIO_ACCOUNT_SID}:${process.env.SMS_AUTH_TOKEN}`
      ).toString('base64');
      const body = new URLSearchParams({
        From: SENDER,
        To: input.recipient,
        Body: input.message,
      });
      const response = await fetch(
        `https://api.twilio.com/2010-04-01/Accounts/${process.env.TWILIO_ACCOUNT_SID}/Messages.json`,
        { method: 'POST', headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' }, body }
      );
      if (response.ok) status = 'Sent (SMS Gateway)';
    } else if (provider === 'fast2sms' &&
               process.env.SMS_API_KEY) {
      const response = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: {
          authorization: process.env.SMS_API_KEY,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          route: 'q',
          sender_id: SENDER,
          message: input.message,
          numbers: input.recipient,
        }),
      });
      if (response.ok) status = 'Sent (SMS Gateway)';
    }
  } catch {
    status = 'Local Outbox';
  }

  const alert: SmsAlert = {
    id: `sms-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    incidentId: input.incidentId,
    sender: SENDER,
    recipient: input.recipient,
    message: input.message,
    status,
    createdAt: new Date().toISOString(),
  };
  const alerts = readAlerts();
  alerts.unshift(alert);
  saveAlerts(alerts.slice(0, 200));
  return alert;
}

export function getSmsAlerts(): SmsAlert[] {
  return readAlerts();
}
