import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { agentEngine } from './server/agentEngine.ts';
import { userStore } from './server/userStore.ts';
import { sendSecurityEmail, getEmailAlerts } from './server/emailNotifier.ts';
import { sendSecuritySms, getSmsAlerts } from './server/smsNotifier.ts';
import {
  readUnblockRequests,
  saveUnblockRequests,
  type UnblockRequest,
} from './server/unblockStore.ts';
import type { ScenarioType } from './src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  const allowedOrigins = new Set(
    (process.env.ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean),
  );

  app.use((req, res, next) => {
    const origin = req.get('Origin');
    if (origin && allowedOrigins.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('Vary', 'Origin');
    }

    if (req.method === 'OPTIONS') {
      res.sendStatus(origin && allowedOrigins.has(origin) ? 204 : 403);
      return;
    }

    next();
  });

  app.use(express.json());

  // --- Banking Portal definitions (staff/admin credentials checked server-side only, never logged) ---
  // Customer Banking ('net-banking') authenticates exclusively against registered users in userStore.
  const BANK_PORTALS: Record<
    string,
    { name: string; username?: string; password?: string; critical: boolean }
  > = {
    'net-banking': {
      name: 'Customer Banking',
      critical: false,
    },
    'staff-teller': {
      name: 'Bank Staff',
      username: 'arryan',
      password: process.env.BANK_STAFF_PASSWORD,
      critical: true,
    },
    'wire-approval': {
      name: 'Money Transfer',
      username: 'harsha',
      password: process.env.BANK_WIRE_PASSWORD,
      critical: true,
    },
    'bank-admin': {
      name: 'Bank Admin',
      username: 'pragnanth',
      password: process.env.BANK_ADMIN_PASSWORD,
      critical: true,
    },
  };

  const USER_ASSIGNED_PORTAL: Record<string, string> = {
    arryan: 'staff-teller',
    harsha: 'wire-approval',
    pragnanth: 'bank-admin',
  };

  // Single-use expiring CAPTCHA challenges for password reset (never expose answers to client)
  const captchaChallenges = new Map<string, { answer: number; expiresAt: number }>();
  const CAPTCHA_TTL_MS = 5 * 60 * 1000;

  function pruneExpiredCaptchas(): void {
    const now = Date.now();
    for (const [id, entry] of Array.from(captchaChallenges.entries())) {
      if (entry.expiresAt <= now) {
        captchaChallenges.delete(id);
      }
    }
  }

  // Track recent failed attempts per IP+username within a 5-minute window
  const loginFailures = new Map<string, number[]>();
  const WINDOW_MS = 5 * 60 * 1000;

  function getClientIp(req: express.Request): string {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) {
      return fwd.split(',')[0].trim();
    }
    return (req.socket?.remoteAddress || '127.0.0.1').replace('::ffff:', '');
  }

  function recordFailure(key: string): number {
    const now = Date.now();
    const list = (loginFailures.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
    list.push(now);
    loginFailures.set(key, list);
    return list.length;
  }

  function getFailureCount(key: string): number {
    const now = Date.now();
    const list = (loginFailures.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
    loginFailures.set(key, list);
    return list.length;
  }

  const ALLOWED_GEO_IDS = new Set([
    'in-telangana',
    'in-del',
    'in-blr',
    'uk-lon',
    'ae-dxb',
    'cn-bj',
    'us-west',
    'jp-tyo',
    'us-east',
    'us-mid',
    'mx-cen',
    'br-se',
    'de-fra',
    'es-mad',
    'ua-kyv',
    'tr-ist',
    'ao-lad',
    'cn-sz',
    'au-syd',
  ]);

  function getSourceGeoId(raw: unknown): string {
    if (typeof raw === 'string' && ALLOWED_GEO_IDS.has(raw.trim())) {
      return raw.trim();
    }
    return 'in-telangana';
  }

  function maskEmail(email: string): string {
    const [name, domain = ''] = email.split('@');
    if (!name) return '******';
    return `${name[0]}****${name[name.length - 1]}@${domain}`;
  }

  function maskMobile(mobile: string): string {
    const digits = mobile.replace(/\D/g, '');
    return digits.length >= 4 ? `******${digits.slice(-4)}` : '******';
  }

  async function sendBlockNotifications(input: {
    username?: string;
    ip: string;
    location: string;
    portalName: string;
    reason: string;
    incidentId: string;
  }): Promise<void> {
    const user = input.username ? userStore.getUser(input.username) : undefined;
    if (!user) return;
    const time = new Date().toLocaleString();
    const emailBody =
      `ShieldX Security Alert\n\n` +
      `Incident ID: ${input.incidentId}\nPortal: ${input.portalName}\n` +
      `Reason: ${input.reason}\nIP: ${input.ip}\nLocation: ${input.location}\nTime: ${time}\n\n` +
      `To request access restoration, contact Bank Admin — pragnanth (Security Team).`;
    await sendSecurityEmail({
      recipient: user.email,
      incidentId: input.incidentId,
      subject: `ShieldX Security Block — Incident ${input.incidentId}`,
      body: emailBody,
    });
    const sms =
      `ShieldX block: ${input.portalName}; Incident ${input.incidentId}; ` +
      `${input.reason}; IP ${input.ip}; ${input.location}; ${time}; ` +
      `Unblock: Bank Admin — pragnanth.`;
    await sendSecuritySms({ recipient: user.mobileNumber, incidentId: input.incidentId, message: sms });
  }

  async function sendRestoredNotifications(input: {
    username?: string;
    ip: string;
    incidentId: string;
  }): Promise<void> {
    const user = input.username ? userStore.getUser(input.username) : undefined;
    if (!user) return;
    const time = new Date().toLocaleString();
    await sendSecurityEmail({
      recipient: user.email,
      incidentId: input.incidentId,
      subject: `ShieldX Access Restored — Incident ${input.incidentId}`,
      body:
        `Access Restored / Unblocked\n\nIncident ID: ${input.incidentId}\n` +
        `IP: ${input.ip}\nTime: ${time}\n\nThe block has been removed by Bank Admin — pragnanth.`,
    });
    await sendSecuritySms({
      recipient: user.mobileNumber,
      incidentId: input.incidentId,
      message:
        `Access Restored: ShieldX incident ${input.incidentId}; IP ${input.ip}; ` +
        `Time ${time}; Unblocked by Bank Admin — pragnanth.`,
    });
  }

  // --- REST API endpoints for NetShield AI Autonomous Agent ---
  app.get('/api/status', (_req, res) => {
    res.json(agentEngine.getSnapshot());
  });

  app.post('/api/agent/start', (_req, res) => {
    res.json(agentEngine.start());
  });

  app.post('/api/agent/stop', (_req, res) => {
    res.json(agentEngine.stop());
  });

  app.post('/api/agent/reset', (_req, res) => {
    loginFailures.clear();
    res.json(agentEngine.reset());
  });

  app.post('/api/agent/inject', (req, res) => {
    const raw = req.body?.scenario;
    const valid: ScenarioType[] = ['brute_force', 'data_transfer', 'normal'];
    const scenario: ScenarioType = valid.includes(raw) ? raw : 'brute_force';
    const event = agentEngine.runAutonomousCycle(scenario);
    res.json({
      event,
      snapshot: agentEngine.getSnapshot(),
    });
  });

  // --- Real External Portal Ingestion API (usable by Banking/Corporate/Campus backends) ---
  app.post('/api/ingest', (req, res) => {
    const body = req.body ?? {};
    const valid: ScenarioType[] = [
      'brute_force',
      'data_transfer',
      'unusual_location',
      'unauthorized_access',
      'normal',
    ];
    const scenario: ScenarioType = valid.includes(body.scenario)
      ? body.scenario
      : 'normal';
    const sourceIp =
      typeof body.sourceIp === 'string' && body.sourceIp.trim()
        ? body.sourceIp.trim()
        : getClientIp(req);

    const result = agentEngine.ingestExternalEvent({
      scenario,
      sourceIp,
      sourceGeoId: getSourceGeoId(body.sourceGeoId),
      targetIp: typeof body.targetIp === 'string' ? body.targetIp : '10.0.10.25',
      portalName: typeof body.portalName === 'string' ? body.portalName : undefined,
      targetAccount: typeof body.targetAccount === 'string' ? body.targetAccount : undefined,
      protocol: typeof body.protocol === 'string' ? body.protocol : 'HTTPS',
      port: Number.isFinite(body.port) ? Number(body.port) : 443,
      failedLogins: Number(body.failedLogins) || 0,
      dataTransferMB: Number(body.dataTransferMB) || 0,
      isOffHours: Boolean(body.isOffHours),
      isTrustedSubnet: Boolean(body.isTrustedSubnet),
      isCriticalTarget: Boolean(body.isCriticalTarget),
      previousLocation: typeof body.previousLocation === 'string' ? body.previousLocation : undefined,
      travelDistanceKm: Number.isFinite(body.travelDistanceKm) ? Number(body.travelDistanceKm) : undefined,
      targetResource: typeof body.targetResource === 'string' ? body.targetResource : undefined,
      isCriticalPolicyViolation: Boolean(body.isCriticalPolicyViolation),
    });

    res.json(result);
  });

  // --- Apex Trust Banking Portal: CAPTCHA challenge, Registration & Password Reset ---
  app.get('/api/portal/captcha', (_req, res) => {
    pruneExpiredCaptchas();
    const a = crypto.randomInt(1, 10);
    const b = crypto.randomInt(1, 10);
    const captchaId = crypto.randomBytes(12).toString('hex');
    captchaChallenges.set(captchaId, {
      answer: a + b,
      expiresAt: Date.now() + CAPTCHA_TTL_MS,
    });
    res.json({
      captchaId,
      question: `${a} + ${b} = ?`,
    });
  });

  app.post('/api/portal/register', (req, res) => {
    const username = String(req.body?.username || '');
    const email = String(req.body?.email || '');
    const mobileNumber = String(req.body?.mobileNumber || '');
    const password = String(req.body?.password || '');

    if (Object.prototype.hasOwnProperty.call(USER_ASSIGNED_PORTAL, username.trim().toLowerCase())) {
      res.status(409).json({
        registered: false,
        message: 'That username is reserved for authorized bank staff.',
      });
      return;
    }

    const result = userStore.register({ username, email, mobileNumber, password });
    if (!result.ok) {
      res.status(result.status).json({
        registered: false,
        message: result.message,
      });
      return;
    }

    res.status(201).json({
      registered: true,
      user: result.user,
      message: 'Account created successfully. You can now sign in to Customer Banking.',
    });
  });

  app.post('/api/portal/forgot-password', (req, res) => {
    pruneExpiredCaptchas();
    const username = String(req.body?.username || '').trim();
    const email = String(req.body?.email || '').trim();
    const newPassword = String(req.body?.newPassword || '');
    const captchaId = String(req.body?.captchaId || '').trim();
    const rawAnswer = String(req.body?.captchaAnswer ?? '').trim();

    if (!captchaId || !rawAnswer) {
      res.status(400).json({
        reset: false,
        message: 'Please complete the "I\'m not a robot" verification.',
      });
      return;
    }

    const challenge = captchaChallenges.get(captchaId);
    // Single-use: consume immediately upon verification attempt
    captchaChallenges.delete(captchaId);

    if (!challenge || challenge.expiresAt <= Date.now()) {
      res.status(400).json({
        reset: false,
        message: 'Verification expired. Please complete the "I\'m not a robot" check again.',
      });
      return;
    }

    const numericAnswer = Number(rawAnswer);
    if (!Number.isFinite(numericAnswer) || numericAnswer !== challenge.answer) {
      res.status(400).json({
        reset: false,
        message: 'Incorrect verification answer. Please try again.',
      });
      return;
    }

    const result = userStore.resetPassword({ username, email, newPassword });
    if (!result.ok) {
      res.status(result.status).json({
        reset: false,
        message: result.message,
      });
      return;
    }

    // Clear recent login failures for this account after successful password reset
    const normUsername = username.toLowerCase();
    for (const key of Array.from(loginFailures.keys())) {
      if (key.endsWith(`::${normUsername}`)) {
        loginFailures.delete(key);
      }
    }

    res.json({
      reset: true,
      message: 'Password updated successfully. Please sign in with your new password.',
    });
  });

  // --- Apex Trust Banking Portal: Real Login Handler Connected to NetShield AI ---
  app.post('/api/portal/login', (req, res) => {
    const portalId = String(req.body?.portalId || 'net-banking');
    const portal = BANK_PORTALS[portalId] ?? BANK_PORTALS['net-banking'];
    const rawUsername = String(req.body?.username || '').trim();
    const normUsername = rawUsername.toLowerCase();
    const password = String(req.body?.password || '');
    const sourceIp = getClientIp(req);
    const sourceGeoId = getSourceGeoId(req.body?.sourceGeoId);
    const hour = new Date().getHours();
    const isOffHours = hour < 8 || hour >= 20;

    if (!rawUsername || !password) {
      res.status(400).json({
        authenticated: false,
        blocked: false,
        failedLogins: 0,
        message: 'Please enter your username and password.',
      });
      return;
    }

    const key = `${sourceIp}::${normUsername}`;

    // 1. Check blocklist FIRST (even a correct password is rejected while blocked)
    const blockedRecord = agentEngine.isBlocked(sourceIp, normUsername);
    if (blockedRecord) {
      const result = agentEngine.ingestExternalEvent({
        scenario: 'brute_force',
        sourceIp,
        sourceGeoId,
        portalName: `Apex Bank · ${portal.name}`,
        targetAccount: normUsername,
        protocol: 'HTTPS',
        port: 443,
        failedLogins: Math.max(5, getFailureCount(key)),
        dataTransferMB: 0.4,
        isOffHours,
        isTrustedSubnet: false,
        isCriticalTarget: portal.critical,
      });
      res.status(403).json({
        authenticated: false,
        decision: result.decision,
        blocked: true,
        failedLogins: getFailureCount(key),
        sourceIp,
        sourceGeoId,
        locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
        incidentId: result.event.id,
        reason: blockedRecord.reason,
        maskedEmail: userStore.getUser(normUsername) ? maskEmail(userStore.getUser(normUsername)!.email) : undefined,
        maskedMobile: userStore.getUser(normUsername) ? maskMobile(userStore.getUser(normUsername)!.mobileNumber) : undefined,
        message: 'Access blocked by ShieldX. Open NetShield AI → Blocked IPs to unblock.',
      });
      return;
    }

    // 2. Enforce strict portal isolation: each username accesses only its respective portal
    const assignedPortal = userStore.isRegisteredUsername(normUsername)
      ? 'net-banking'
      : USER_ASSIGNED_PORTAL[normUsername];
    if (assignedPortal !== undefined && assignedPortal !== portalId) {
      const resourcePath =
        portalId === 'bank-admin'
          ? '/admin/settings'
          : portalId === 'wire-approval'
            ? '/wire/approve'
            : portalId === 'staff-teller'
              ? '/teller/console'
              : '/customer/portal';
      const result = agentEngine.ingestExternalEvent({
        scenario: 'unauthorized_access',
        sourceIp,
        sourceGeoId,
        portalName: `Apex Bank · ${portal.name}`,
        targetAccount: normUsername,
        protocol: 'HTTPS',
        port: 443,
        failedLogins: 0,
        dataTransferMB: 0.2,
        isOffHours,
        isTrustedSubnet: false,
        isCriticalTarget: true,
        targetResource: resourcePath,
        isCriticalPolicyViolation: true,
      });
      res.status(403).json({
        authenticated: false,
        decision: result.decision,
        blocked: result.blocked,
        failedLogins: 0,
        sourceIp,
        sourceGeoId,
        locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
        incidentId: result.event.id,
        reason: `Unauthorized access to ${resourcePath}`,
        maskedEmail: userStore.getUser(normUsername) ? maskEmail(userStore.getUser(normUsername)!.email) : undefined,
        maskedMobile: userStore.getUser(normUsername) ? maskMobile(userStore.getUser(normUsername)!.mobileNumber) : undefined,
        message: `Unauthorized access: ${rawUsername} does not have permission for ${resourcePath}. Blocked by ShieldX.`,
      });
      if (result.blocked) {
        void sendBlockNotifications({
          username: normUsername,
          ip: sourceIp,
          location: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
          portalName: `Apex Bank · ${portal.name}`,
          reason: `Unauthorized access to ${resourcePath}`,
          incidentId: result.event.id,
        });
      }
      return;
    }

    // 3. Verify credentials server-side (never forward or log raw passwords)
    let isValid = false;
    let displayUsername = rawUsername;
    if (portalId === 'net-banking') {
      const auth = userStore.verifyLogin(normUsername, password);
      isValid = auth.ok;
      if (auth.user) {
        displayUsername = auth.user.displayUsername;
      }
    } else {
      isValid =
        Boolean(portal.username) &&
        normUsername === portal.username?.toLowerCase() &&
        password === portal.password;
    }

    if (isValid) {
      loginFailures.delete(key);

      // 3a. Check Unusual Login Location (Impossible Travel) against previous login city
      const travel = agentEngine.checkImpossibleTravel(normUsername, sourceGeoId);
      if (travel.detected) {
        const result = agentEngine.ingestExternalEvent({
          scenario: 'unusual_location',
          sourceIp,
          sourceGeoId,
          portalName: `Apex Bank · ${portal.name}`,
          targetAccount: normUsername,
          protocol: 'HTTPS',
          port: 443,
          failedLogins: 0,
          dataTransferMB: 0.4,
          isOffHours,
          isTrustedSubnet: false,
          isCriticalTarget: portal.critical || travel.critical,
          previousLocation: travel.prevLocation,
          travelDistanceKm: travel.distanceKm,
          isCriticalPolicyViolation: travel.critical,
        });
        const newCity = `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`;
        const status = result.blocked ? 403 : 429;
        res.status(status).json({
          authenticated: false,
          decision: result.decision,
          blocked: result.blocked,
          retryAfterSeconds: result.retryAfterSeconds,
          failedLogins: 0,
          sourceIp,
          sourceGeoId,
          locationLabel: newCity,
          previousLocation: travel.prevLocation,
          travelDistanceKm: travel.distanceKm,
          incidentId: result.event.id,
          reason: `Impossible travel: ${travel.prevLocation} → ${newCity}`,
          maskedEmail: userStore.getUser(normUsername) ? maskEmail(userStore.getUser(normUsername)!.email) : undefined,
          maskedMobile: userStore.getUser(normUsername) ? maskMobile(userStore.getUser(normUsername)!.mobileNumber) : undefined,
          message: travel.critical
            ? `Impossible travel detected: ${travel.prevLocation} → ${newCity} (${travel.distanceKm} km). Blocked by NetShield AI.`
            : `Unusual login location: ${travel.prevLocation} → ${newCity} (${travel.distanceKm} km). Cooldown applied.`,
        });
        if (result.blocked) {
          void sendBlockNotifications({
            username: normUsername,
            ip: sourceIp,
            location: newCity,
            portalName: `Apex Bank · ${portal.name}`,
            reason: `Impossible travel: ${travel.prevLocation} → ${newCity}`,
            incidentId: result.event.id,
          });
        }
        return;
      }

      agentEngine.recordUserLocation(normUsername, sourceGeoId);
      const result = agentEngine.ingestExternalEvent({
        scenario: 'normal',
        sourceIp,
        sourceGeoId,
        portalName: `Apex Bank · ${portal.name}`,
        targetAccount: normUsername,
        protocol: 'HTTPS',
        port: 443,
        failedLogins: 0,
        dataTransferMB: 1.2,
        isOffHours: false,
        isTrustedSubnet: true,
        isCriticalTarget: portal.critical,
      });
      res.json({
        authenticated: true,
        username: displayUsername,
        decision: result.decision,
        blocked: false,
        failedLogins: 0,
        sourceIp,
        sourceGeoId,
        locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
      });
      return;
    }

    // 4. Record failure and ask NetShield AI to reason & decide
    const failedLogins = recordFailure(key);
    const result = agentEngine.ingestExternalEvent({
      scenario: failedLogins >= 3 ? 'brute_force' : 'normal',
      sourceIp,
      sourceGeoId,
      portalName: `Apex Bank · ${portal.name}`,
      targetAccount: normUsername,
      protocol: 'HTTPS',
      port: 443,
      failedLogins,
      dataTransferMB: 0.3,
      isOffHours,
      isTrustedSubnet: failedLogins < 3,
      isCriticalTarget: portal.critical,
    });

    res.status(result.blocked ? 403 : result.decision === 'RATE_LIMIT' ? 429 : 401).json({
      authenticated: false,
      decision: result.decision,
      blocked: result.blocked,
      retryAfterSeconds: result.retryAfterSeconds,
      failedLogins,
      sourceIp,
      sourceGeoId,
      locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
      incidentId: result.event.id,
      reason: `Repeated failed logins (${failedLogins})`,
      maskedEmail: userStore.getUser(normUsername) ? maskEmail(userStore.getUser(normUsername)!.email) : undefined,
      maskedMobile: userStore.getUser(normUsername) ? maskMobile(userStore.getUser(normUsername)!.mobileNumber) : undefined,
      message: result.blocked
        ? 'Repeated failed logins detected. Account/IP blocked by ShieldX.'
        : portalId === 'net-banking' && !userStore.isRegisteredUsername(normUsername)
          ? `Unregistered or invalid credentials (attempt ${failedLogins}). Please register first.`
          : undefined,
    });
    if (result.blocked) {
      void sendBlockNotifications({
        username: normUsername,
        ip: sourceIp,
        location: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
        portalName: `Apex Bank · ${portal.name}`,
        reason: `Repeated failed logins (${failedLogins})`,
        incidentId: result.event.id,
      });
    }
  });

  // --- Apex Trust Banking Portal: Data Export Trigger (Unusual Data Transfer Demo) ---
  app.post('/api/portal/export', (req, res) => {
    const portalId = String(req.body?.portalId || 'net-banking');
    const portal = BANK_PORTALS[portalId] ?? BANK_PORTALS['net-banking'];
    const username = String(req.body?.username || '').trim().toLowerCase() || 'customer';
    const exportType = req.body?.exportType === 'bulk_ledger' ? 'bulk_ledger' : 'statement';
    const isOffHours = Boolean(req.body?.isOffHours);
    const sourceIp = getClientIp(req);
    const sourceGeoId = getSourceGeoId(req.body?.sourceGeoId);
    const dataTransferMB = exportType === 'bulk_ledger' ? 850 : 12;

    const result = agentEngine.ingestExternalEvent({
      scenario: exportType === 'bulk_ledger' ? 'data_transfer' : 'normal',
      sourceIp,
      sourceGeoId,
      portalName: `Apex Bank · ${portal.name}`,
      targetAccount: username,
      protocol: 'TLS/EXPORT',
      port: 443,
      failedLogins: 0,
      dataTransferMB,
      isOffHours: exportType === 'bulk_ledger' ? isOffHours : false,
      isTrustedSubnet: exportType !== 'bulk_ledger',
      isCriticalTarget: true,
    });

    res.status(result.blocked ? 403 : 200).json({
      decision: result.decision,
      blocked: result.blocked,
      dataTransferMB,
      sourceIp,
      sourceGeoId,
      locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
      incidentId: result.event.id,
      reason: `Off-hours bulk export (${dataTransferMB} MB)`,
    });
    if (result.blocked) {
      void sendBlockNotifications({
        username,
        ip: sourceIp,
        location: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
        portalName: `Apex Bank · ${portal.name}`,
        reason: `Off-hours bulk export (${dataTransferMB} MB)`,
        incidentId: result.event.id,
      });
    }
  });

  // --- Apex Trust Banking Portal: Restricted Page Access Check (Unauthorized Access Demo) ---
  app.post('/api/portal/access', (req, res) => {
    const portalId = String(req.body?.portalId || 'net-banking');
    const portal = BANK_PORTALS[portalId] ?? BANK_PORTALS['net-banking'];
    const username = String(req.body?.username || '').trim().toLowerCase() || 'customer';
    const targetResource = String(req.body?.targetResource || '/admin/settings');
    const sourceIp = getClientIp(req);
    const sourceGeoId = getSourceGeoId(req.body?.sourceGeoId);
    const hour = new Date().getHours();
    const isOffHours = hour < 8 || hour >= 20;

    const ALLOWED_ROLES: Record<string, string[]> = {
      '/teller/console': ['staff-teller', 'bank-admin'],
      '/wire/approve': ['wire-approval', 'bank-admin'],
      '/admin/settings': ['bank-admin'],
    };

    const allowedPortals = ALLOWED_ROLES[targetResource] ?? ['bank-admin'];
    const authorized = allowedPortals.includes(portalId);

    const result = agentEngine.ingestExternalEvent({
      scenario: authorized ? 'normal' : 'unauthorized_access',
      sourceIp,
      sourceGeoId,
      portalName: `Apex Bank · ${portal.name}`,
      targetAccount: username,
      protocol: 'HTTPS',
      port: 443,
      failedLogins: 0,
      dataTransferMB: 0.2,
      isOffHours: authorized ? false : isOffHours,
      isTrustedSubnet: authorized,
      isCriticalTarget: true,
      targetResource,
      isCriticalPolicyViolation: !authorized,
    });

    res.status(authorized ? 200 : 403).json({
      authorized,
      decision: result.decision,
      blocked: result.blocked,
      targetResource,
      sourceIp,
      sourceGeoId,
      locationLabel: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
      incidentId: result.event.id,
      reason: `Unauthorized access to ${targetResource}`,
      message: authorized
        ? `Access granted to ${targetResource} (${portal.name}).`
        : `Unauthorized access: ${username} (${portal.name}) cannot open ${targetResource}. Blocked by NetShield AI.`,
    });
    if (!authorized && result.blocked) {
      void sendBlockNotifications({
        username,
        ip: sourceIp,
        location: `${result.event.sourceGeo.city}, ${result.event.sourceGeo.country}`,
        portalName: `Apex Bank · ${portal.name}`,
        reason: `Unauthorized access to ${targetResource}`,
        incidentId: result.event.id,
      });
    }
  });

  app.post('/api/portal/request-unblock', (req, res) => {
    const ip = String(req.body?.ip || getClientIp(req));
    const username = String(req.body?.username || '').trim().toLowerCase();
    const blockKey = String(req.body?.blockKey || (username ? `${ip}::${username}` : ip));
    const note = String(req.body?.note || '').trim().slice(0, 500);
    const blocked = agentEngine.isBlocked(ip, username || undefined);
    if (!blocked) {
      res.status(404).json({ requested: false, message: 'No active block was found for this request.' });
      return;
    }

    const requests = readUnblockRequests();
    const id = `ubr-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const request: UnblockRequest = {
      id,
      ip,
      blockKey,
      username,
      portalName: blocked.portalName || 'Apex Trust Bank',
      reason: blocked.reason,
      note,
      status: 'pending',
      createdAt: new Date().toISOString(),
      incidentId: blocked.eventId,
    };
    requests.unshift(request);
    saveUnblockRequests(requests);
    res.status(201).json({
      requested: true,
      requestId: id,
      message: 'Unblock request submitted to Bank Admin — pragnanth (Security Team).',
    });
  });

  app.get('/api/alerts/emails', (_req, res) => {
    res.json({
      emails: getEmailAlerts(),
      smsAlerts: getSmsAlerts(),
      unblockRequests: readUnblockRequests(),
      smtpConfigured: Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS),
      smsConfigured: Boolean(
        ((process.env.SMS_PROVIDER || '').toLowerCase() === 'twilio' &&
          process.env.TWILIO_ACCOUNT_SID && process.env.SMS_AUTH_TOKEN) ||
        ((process.env.SMS_PROVIDER || '').toLowerCase() === 'fast2sms' && process.env.SMS_API_KEY)
      ),
    });
  });

  app.post('/api/unblock-requests/:id/approve', (req, res) => {
    const requests = readUnblockRequests();
    const request = requests.find((item) => item.id === req.params.id);
    if (!request) {
      res.status(404).json({ approved: false, message: 'Unblock request not found.' });
      return;
    }
    request.status = 'approved';
    request.resolvedAt = new Date().toISOString();
    for (const item of requests) {
      if (
        item.status === 'pending' &&
        item.ip === request.ip &&
        item.username === request.username
      ) {
        item.status = 'approved';
        item.resolvedAt = request.resolvedAt;
      }
    }
    saveUnblockRequests(requests);

    for (const key of Array.from(loginFailures.keys())) {
      if (key === request.ip || key.startsWith(`${request.ip}::`) ||
          (request.username && key.endsWith(`::${request.username}`))) {
        loginFailures.delete(key);
      }
    }
    const snapshot = agentEngine.unblockIp(request.blockKey);
    void sendRestoredNotifications({
      username: request.username,
      ip: request.ip,
      incidentId: request.incidentId,
    });
    res.json({ approved: true, snapshot });
  });

  app.post('/api/unblock-requests/:id/dismiss', (req, res) => {
    const requests = readUnblockRequests();
    const request = requests.find((item) => item.id === req.params.id);
    if (!request) {
      res.status(404).json({ dismissed: false, message: 'Unblock request not found.' });
      return;
    }
    request.status = 'dismissed';
    request.resolvedAt = new Date().toISOString();
    saveUnblockRequests(requests);
    res.json({ dismissed: true, request });
  });

  app.delete('/api/blocked/:ip', async (req, res) => {
    const ipOrKey = decodeURIComponent(req.params.ip);
    const snapshotBefore = agentEngine.getSnapshot();
    const block = snapshotBefore.blockedIps.find(
      (item) => item.ip === ipOrKey || item.blockKey === ipOrKey
    );
    // Clear matching login failure counts when an admin unblocks the IP/account
    for (const key of Array.from(loginFailures.keys())) {
      if (key === ipOrKey || key.startsWith(`${ipOrKey}::`)) {
        loginFailures.delete(key);
      }
    }
    const requests = readUnblockRequests();
    for (const request of requests) {
      if (request.status === 'pending' &&
          (request.blockKey === ipOrKey || request.ip === ipOrKey ||
           (block && request.ip === block.ip))) {
        request.status = 'approved';
        request.resolvedAt = new Date().toISOString();
      }
    }
    saveUnblockRequests(requests);
    const snapshot = agentEngine.unblockIp(ipOrKey);
    if (block) {
      await sendRestoredNotifications({
        username: block.targetAccount,
        ip: block.ip,
        incidentId: block.eventId,
      });
    }
    res.json(snapshot);
  });

  app.get('/api/export', (req, res) => {
    const format = String(req.query.format || 'json').toLowerCase();
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="netshield-events-${stamp}.csv"`);
      res.send(agentEngine.exportCsv());
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="netshield-logs-${stamp}.json"`);
    res.send(JSON.stringify(agentEngine.exportJson(), null, 2));
  });

  // --- Serve Vite in development or static dist/ in production ---
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetShield AI running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NetShield AI server:', err);
  process.exit(1);
});
