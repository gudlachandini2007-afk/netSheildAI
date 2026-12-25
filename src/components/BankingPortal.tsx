import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  KeyRound,
  Landmark,
  Lock,
  LogOut,
  MapPin,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { apiUrl } from '../api';

interface LocationOption {
  id: string;
  label: string;
}

const LOCATION_OPTIONS: LocationOption[] = [
  { id: 'in-telangana', label: 'Hyderabad, Telangana, India' },
  { id: 'in-del', label: 'New Delhi, India' },
  { id: 'in-blr', label: 'Bengaluru, India' },
  { id: 'uk-lon', label: 'London, United Kingdom' },
  { id: 'ae-dxb', label: 'Dubai, UAE' },
  { id: 'cn-bj', label: 'Beijing, China' },
  { id: 'us-west', label: 'Los Angeles, USA' },
  { id: 'jp-tyo', label: 'Tokyo, Japan' },
];

interface PortalDef {
  id: string;
  name: string;
  role: string;
  critical: boolean;
}

const BANK_PORTALS: PortalDef[] = [
  {
    id: 'net-banking',
    name: 'Customer Banking',
    role: 'Customer',
    critical: false,
  },
  {
    id: 'staff-teller',
    name: 'Bank Staff',
    role: 'Branch Teller',
    critical: true,
  },
  {
    id: 'wire-approval',
    name: 'Money Transfer',
    role: 'Senior Approver',
    critical: true,
  },
  {
    id: 'bank-admin',
    name: 'Bank Admin',
    role: 'Core Administrator',
    critical: true,
  },
];

interface PortalFeedback {
  type: 'allow' | 'suspicious' | 'blocked' | 'success';
  title: string;
  message: string;
  decision?: string;
  attempts?: number;
  clientIp?: string;
  locationLabel?: string;
  incidentId?: string;
  reason?: string;
  maskedEmail?: string;
  maskedMobile?: string;
}

interface SessionInfo {
  portalId: string;
  portalName: string;
  username: string;
  role: string;
  clientIp: string;
  locationId: string;
  locationLabel: string;
}

interface CaptchaChallenge {
  captchaId: string;
  question: string;
}

type AuthMode = 'login' | 'register' | 'forgot';

export const BankingPortal: React.FC = () => {
  const [selectedPortalId, setSelectedPortalId] = useState<string>(BANK_PORTALS[0].id);
  const [authMode, setAuthMode] = useState<AuthMode>('login');
  const [locationId, setLocationId] = useState<string>(LOCATION_OPTIONS[0].id);

  // Sign In fields
  const [username, setUsername] = useState<string>('');
  const [password, setPassword] = useState<string>('');

  // Register fields
  const [regUsername, setRegUsername] = useState<string>('');
  const [regEmail, setRegEmail] = useState<string>('');
  const [regMobile, setRegMobile] = useState<string>('');
  const [regPassword, setRegPassword] = useState<string>('');

  // Forgot Password + CAPTCHA fields
  const [fpUsername, setFpUsername] = useState<string>('');
  const [fpEmail, setFpEmail] = useState<string>('');
  const [fpNewPassword, setFpNewPassword] = useState<string>('');
  const [notRobotChecked, setNotRobotChecked] = useState<boolean>(false);
  const [captcha, setCaptcha] = useState<CaptchaChallenge | null>(null);
  const [captchaAnswer, setCaptchaAnswer] = useState<string>('');
  const [captchaLoading, setCaptchaLoading] = useState<boolean>(false);

  const [submitting, setSubmitting] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [feedback, setFeedback] = useState<PortalFeedback | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [offHours, setOffHours] = useState(true);
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [unblockNote, setUnblockNote] = useState('');
  const [unblockStatus, setUnblockStatus] = useState<string | null>(null);

  const selectedLocation =
    LOCATION_OPTIONS.find((loc) => loc.id === locationId) ?? LOCATION_OPTIONS[0];

  const selectedPortal =
    BANK_PORTALS.find((p) => p.id === selectedPortalId) ?? BANK_PORTALS[0];

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = setInterval(() => {
      setCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(t);
  }, [cooldown]);

  const fetchCaptcha = async () => {
    setCaptchaLoading(true);
    setCaptchaAnswer('');
    try {
      const res = await fetch(apiUrl('/api/portal/captcha'));
      const data = await res.json();
      if (data.captchaId && data.question) {
        setCaptcha({ captchaId: data.captchaId, question: data.question });
      }
    } catch {
      setCaptcha(null);
    } finally {
      setCaptchaLoading(false);
    }
  };

  const switchAuthMode = (nextMode: AuthMode) => {
    setAuthMode(nextMode);
    setFeedback(null);
    if (nextMode === 'register' || nextMode === 'forgot') {
      setSelectedPortalId('net-banking');
    }
    if (nextMode === 'forgot') {
      setNotRobotChecked(false);
      setCaptcha(null);
      setCaptchaAnswer('');
    }
  };

  const handlePortalSwitch = (id: string) => {
    setSelectedPortalId(id);
    setAuthMode('login');
    setUsername('');
    setPassword('');
    setFeedback(null);
  };

  const handleRobotToggle = async (checked: boolean) => {
    setNotRobotChecked(checked);
    if (checked) {
      await fetchCaptcha();
    } else {
      setCaptcha(null);
      setCaptchaAnswer('');
    }
  };

  const handleRequestUnblock = async () => {
    if (!feedback?.clientIp) return;
    setUnblockStatus(null);
    try {
      const res = await fetch(apiUrl('/api/portal/request-unblock'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: feedback.clientIp,
          username: username.trim(),
          blockKey: username.trim() ? `${feedback.clientIp}::${username.trim().toLowerCase()}` : feedback.clientIp,
          note: unblockNote,
        }),
      });
      const data = await res.json();
      setUnblockStatus(data.message || (data.requested ? 'Unblock request submitted.' : 'Request could not be submitted.'));
    } catch {
      setUnblockStatus('Unable to submit the unblock request.');
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (cooldown > 0 || submitting) return;
    setSubmitting(true);
    try {
      const res = await fetch(apiUrl('/api/portal/login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          portalId: selectedPortalId,
          username: username.trim(),
          password,
          sourceGeoId: locationId,
        }),
      });
      const data = await res.json();
      const locLabel = data.locationLabel ?? selectedLocation.label;

      if (data.decision === 'BLOCK_IP' || data.decision === 'DROP_BLOCKED') {
        const isTravel = Boolean(data.previousLocation);
        const isUnauth = String(data.message || '').toLowerCase().includes('unauthorized');
        setFeedback({
          type: 'blocked',
          title:
            data.decision === 'DROP_BLOCKED'
              ? 'Access Denied (Blocked)'
              : isTravel
                ? 'Impossible Travel Detected — Blocked'
                : isUnauth
                  ? 'Unauthorized Access — Blocked'
                  : 'Account / IP Blocked',
          message:
            data.message ??
            'Blocked by ShieldX. Open NetShield AI → Blocked IPs to unblock.',
          decision: data.decision,
          attempts: data.failedLogins,
          clientIp: data.sourceIp,
          locationLabel: locLabel,
          incidentId: data.incidentId,
          reason: data.reason,
          maskedEmail: data.maskedEmail,
          maskedMobile: data.maskedMobile,
        });
        return;
      }

      if (data.authenticated) {
        setSession({
          portalId: selectedPortal.id,
          portalName: selectedPortal.name,
          username: data.username || username.trim(),
          role: selectedPortal.role,
          clientIp: data.sourceIp,
          locationId,
          locationLabel: locLabel,
        });
        setPassword('');
        setFeedback(null);
        setExportStatus(null);
        return;
      }

      if (data.decision === 'RATE_LIMIT') {
        const wait = Number(data.retryAfterSeconds) || 10;
        const isTravel = Boolean(data.previousLocation);
        setCooldown(wait);
        setFeedback({
          type: 'suspicious',
          title: isTravel
            ? 'Unusual Login Location Detected'
            : 'Suspicious Login Activity Detected',
          message:
            data.message ??
            `Incorrect password (${data.failedLogins} tries). ShieldX applied a ${wait}s cooldown.`,
          decision: data.decision,
          attempts: data.failedLogins,
          clientIp: data.sourceIp,
          locationLabel: locLabel,
        });
      } else {
        setFeedback({
          type: 'allow',
          title: 'Invalid Credentials',
          message:
            data.message ??
            `Incorrect password (attempt ${data.failedLogins}). Access remains allowed.`,
          decision: data.decision,
          attempts: data.failedLogins,
          clientIp: data.sourceIp,
          locationLabel: locLabel,
        });
      }
    } catch {
      setFeedback({
        type: 'allow',
        title: 'Connection Error',
        message: 'Unable to reach Apex Trust Bank authentication service.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await fetch(apiUrl('/api/portal/register'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: regUsername.trim(),
          email: regEmail.trim(),
          mobileNumber: regMobile.trim(),
          password: regPassword,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.registered) {
        setFeedback({
          type: 'suspicious',
          title: 'Registration Failed',
          message: data.message ?? 'Could not create your account. Please check your details.',
        });
        return;
      }

      const createdUsername = data.user?.displayUsername || regUsername.trim();
      setSelectedPortalId('net-banking');
      setAuthMode('login');
      setUsername(createdUsername);
      setPassword('');
      setRegUsername('');
      setRegEmail('');
      setRegMobile('');
      setRegPassword('');
      setFeedback({
        type: 'success',
        title: 'Account Registered',
        message: data.message ?? 'Your account is ready. Please sign in to Customer Banking.',
      });
    } catch {
      setFeedback({
        type: 'allow',
        title: 'Connection Error',
        message: 'Unable to reach Apex Trust Bank registration service.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    if (!notRobotChecked || !captcha || !captchaAnswer.trim()) {
      setFeedback({
        type: 'suspicious',
        title: 'Verification Required',
        message: 'Please check "I\'m not a robot" and answer the verification prompt before resetting your password.',
      });
      return;
    }

    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await fetch(apiUrl('/api/portal/forgot-password'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: fpUsername.trim(),
          email: fpEmail.trim(),
          newPassword: fpNewPassword,
          captchaId: captcha.captchaId,
          captchaAnswer: captchaAnswer.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.reset) {
        setFeedback({
          type: 'suspicious',
          title: 'Password Reset Failed',
          message: data.message ?? 'Could not verify your identity. Please try again.',
        });
        await fetchCaptcha();
        return;
      }

      const resetUser = fpUsername.trim();
      setSelectedPortalId('net-banking');
      setAuthMode('login');
      setUsername(resetUser);
      setPassword('');
      setFpUsername('');
      setFpEmail('');
      setFpNewPassword('');
      setNotRobotChecked(false);
      setCaptcha(null);
      setCaptchaAnswer('');
      setFeedback({
        type: 'success',
        title: 'Password Updated',
        message: data.message ?? 'Your password has been reset. Please sign in with your new password.',
      });
    } catch {
      setFeedback({
        type: 'allow',
        title: 'Connection Error',
        message: 'Unable to reach Apex Trust Bank password reset service.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleExport = async (kind: 'statement' | 'bulk_ledger') => {
    if (!session) return;
    setExportStatus(null);
    const res = await fetch(apiUrl('/api/portal/export'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        portalId: session.portalId,
        username: session.username,
        exportType: kind,
        isOffHours: offHours,
        sourceGeoId: locationId,
      }),
    });
    const data = await res.json();
    const locLabel = data.locationLabel ?? selectedLocation.label;
    if (data.blocked) {
      setSession(null);
      setFeedback({
        type: 'blocked',
        title: 'Transfer Blocked by ShieldX',
        message: `Unusual off-hours export (${data.dataTransferMB} MB) from ${locLabel} was flagged and blocked. Check NetShield AI → Blocked IPs.`,
        decision: data.decision,
        clientIp: data.sourceIp,
        locationLabel: locLabel,
        incidentId: data.incidentId,
        reason: data.reason,
      });
      return;
    }
    if (data.decision === 'RATE_LIMIT') {
      setExportStatus(
        `Suspicious export flagged (${data.dataTransferMB} MB) from ${locLabel} — ShieldX throttled bandwidth (RATE_LIMIT).`
      );
      return;
    }
    setExportStatus(`Monthly statement downloaded safely (${data.dataTransferMB} MB — ${locLabel} — ALLOW).`);
  };

  const handleRestrictedAccess = async (targetResource: string) => {
    if (!session) return;
    setExportStatus(null);
    const res = await fetch(apiUrl('/api/portal/access'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        portalId: session.portalId,
        username: session.username,
        targetResource,
        sourceGeoId: locationId,
      }),
    });
    const data = await res.json();
    const locLabel = data.locationLabel ?? selectedLocation.label;
    if (!data.authorized || data.blocked) {
      setSession(null);
      setFeedback({
        type: 'blocked',
        title: 'Unauthorized Access — Blocked',
        message:
          data.message ??
          `Access to ${targetResource} denied and blocked by ShieldX.`,
        decision: data.decision,
        clientIp: data.sourceIp,
        locationLabel: locLabel,
      });
      return;
    }
    setExportStatus(`Authorized: opened ${targetResource} safely (${locLabel} — ALLOW).`);
  };

  return (
    <div className="min-h-screen bg-[#07111e] text-[#e8eef7] flex flex-col">
      {/* Top Institutional Bank Bar */}
      <header className="border-b border-white/10 bg-[#0a1829]/95 px-5 sm:px-8 py-3.5 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#12314f] border border-[#38bdf8]/35 flex items-center justify-center">
            <Landmark className="w-5 h-5 text-[#67e8f9]" />
          </div>
          <div>
            <div className="text-lg font-semibold tracking-tight text-white leading-none">
              Apex Trust Bank
            </div>
            <div className="text-xs text-[#8ba5c0] mt-0.5">
              Protected by ShieldX · Powered by NetShield AI
            </div>
          </div>
        </div>

        <a
          href="/"
          className="flex items-center gap-1.5 text-xs font-medium text-[#7dd3fc] hover:text-white border border-white/15 hover:border-[#38bdf8]/60 rounded-md px-3 py-1.5 transition-colors whitespace-nowrap"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          NetShield AI Dashboard
        </a>
      </header>

      {/* Main Workspace */}
      <main className="flex-1 flex items-center justify-center p-4 sm:p-6 lg:p-8">
        {!session ? (
          <div className="w-full max-w-[1200px] max-h-[calc(100vh-128px)] overflow-y-auto cyber-scroll rounded-xl border border-white/12 bg-[#0c1d33] p-8 sm:p-10 lg:p-12 flex flex-col gap-6">
            <div>
              <div className="flex items-center gap-2 text-sm font-medium text-[#6ee7b7]">
                <ShieldCheck className="w-5 h-5" />
                <span>Real-time login protection active</span>
              </div>
              <h1 className="text-3xl lg:text-4xl font-semibold text-white mt-3">
                {authMode === 'register'
                  ? 'Register — Customer Banking'
                  : authMode === 'forgot'
                    ? 'Reset Password'
                    : selectedPortal.name}
              </h1>
              <p className="text-base text-[#94adc7] mt-2">
                {authMode === 'register'
                  ? 'Create a new Customer Banking account. Only registered users can sign in.'
                  : authMode === 'forgot'
                    ? 'Verify your registered username, email, and complete the CAPTCHA to set a new password.'
                    : 'Sign in with your banking credentials. Repeated failed attempts are automatically evaluated by ShieldX.'}
              </p>

              {/* Auth Mode Tabs */}
              <div className="mt-4 flex items-center gap-2 border-b border-white/10 pb-3">
                <button
                  type="button"
                  onClick={() => switchAuthMode('login')}
                  className={`px-4 py-2 rounded-md text-sm font-medium transition-colors cursor-pointer ${
                    authMode === 'login'
                      ? 'bg-[#0ea5e9] text-[#031221]'
                      : 'text-[#9cb4cc] hover:text-white hover:bg-white/5'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => switchAuthMode('register')}
                  className={`px-4 py-2 rounded-md text-sm font-medium transition-colors cursor-pointer ${
                    authMode === 'register'
                      ? 'bg-[#0ea5e9] text-[#031221]'
                      : 'text-[#9cb4cc] hover:text-white hover:bg-white/5'
                  }`}
                >
                  Register
                </button>
                <button
                  type="button"
                  onClick={() => switchAuthMode('forgot')}
                  className={`px-4 py-2 rounded-md text-sm font-medium transition-colors cursor-pointer ${
                    authMode === 'forgot'
                      ? 'bg-[#0ea5e9] text-[#031221]'
                      : 'text-[#9cb4cc] hover:text-white hover:bg-white/5'
                  }`}
                >
                  Forgot Password
                </button>
              </div>

              {/* Portal Selector (shown during Sign In) */}
              {authMode === 'login' && (
                <div className="mt-4 grid grid-cols-2 gap-2">
                  {BANK_PORTALS.map((p) => {
                    const active = p.id === selectedPortalId;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => handlePortalSwitch(p.id)}
                        className={`px-4 py-3 rounded-lg text-sm font-medium text-left border transition-colors cursor-pointer ${
                          active
                            ? 'bg-[#12314f] border-[#38bdf8]/70 text-white'
                            : 'bg-[#091526] border-white/10 text-[#9cb4cc] hover:border-white/25 hover:text-white'
                        }`}
                      >
                        {p.name}
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Live Decision Feedback Banner */}
              {feedback && (
                <div
                  className={`mt-5 rounded-lg border px-4 py-3 text-sm flex items-start gap-3 ${
                    feedback.type === 'success'
                      ? 'border-[#10b981]/55 bg-[#10b981]/12 text-[#a7f3d0]'
                      : feedback.type === 'blocked'
                        ? 'border-[#ff4d6d]/60 bg-[#ff4d6d]/12 text-[#ffc2cd]'
                        : feedback.type === 'suspicious'
                          ? 'border-[#f59e0b]/60 bg-[#f59e0b]/12 text-[#fde68a]'
                          : 'border-[#38bdf8]/40 bg-[#38bdf8]/10 text-[#bae6fd]'
                  }`}
                >
                  {feedback.type === 'success' ? (
                    <CheckCircle2 className="w-5 h-5 text-[#34d399] shrink-0 mt-0.5" />
                  ) : feedback.type === 'blocked' ? (
                    <ShieldBan className="w-5 h-5 text-[#ff4d6d] shrink-0 mt-0.5" />
                  ) : feedback.type === 'suspicious' ? (
                    <AlertTriangle className="w-5 h-5 text-[#fbbf24] shrink-0 mt-0.5" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-[#38bdf8] shrink-0 mt-0.5" />
                  )}
                  <div>
                    <div className="font-semibold text-white">{feedback.title}</div>
                    <div className="text-xs mt-0.5 leading-relaxed">{feedback.message}</div>
                    {feedback.clientIp && (
                      <div className="text-[13px] font-mono opacity-80 mt-1">
                        IP: {feedback.clientIp}
                        {feedback.locationLabel ? ` · ${feedback.locationLabel}` : ''} · Decision: {feedback.decision}
                      </div>
                    )}
                    {feedback.type === 'blocked' && (
                      <div className="mt-2 space-y-2">
                        {feedback.reason && <div className="text-[13px]">Reason: {feedback.reason}</div>}
                        {feedback.incidentId && <div className="text-[13px] font-mono">Incident ID: {feedback.incidentId}</div>}
                        {(feedback.maskedEmail || feedback.maskedMobile) && (
                          <div className="text-[13px]">
                            {feedback.maskedEmail && <span>Email: {feedback.maskedEmail}</span>}
                            {feedback.maskedEmail && feedback.maskedMobile && <span> · </span>}
                            {feedback.maskedMobile && <span>Mobile: {feedback.maskedMobile}</span>}
                          </div>
                        )}
                        <div className="text-[13px]">Handler: Bank Admin (pragnanth · Security Team)</div>
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <input
                            value={unblockNote}
                            onChange={(e) => setUnblockNote(e.target.value)}
                            placeholder="Optional note"
                            maxLength={500}
                            className="min-w-[180px] flex-1 rounded-md border border-[#ff4d6d]/35 bg-[#071220] px-2.5 py-1.5 text-xs text-white"
                          />
                          <button
                            type="button"
                            onClick={handleRequestUnblock}
                            className="rounded-md border border-[#ff4d6d]/55 px-3 py-1.5 text-xs text-[#ffd0d8] hover:bg-[#ff4d6d]/15"
                          >
                            Request Unblock
                          </button>
                        </div>
                        {unblockStatus && <div className="text-[13px] text-white">{unblockStatus}</div>}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Sign In Form */}
              {authMode === 'login' && (
                <form onSubmit={handleLogin} className="mt-5 space-y-4">
                  <div>
                    <label
                      htmlFor="portal-location"
                      className="flex items-center gap-1.5 text-xs font-medium text-[#adc2d8] mb-1.5"
                    >
                      <MapPin className="w-3.5 h-3.5 text-[#38bdf8]" />
                      Login Location
                    </label>
                    <select
                      id="portal-location"
                      value={locationId}
                      onChange={(e) => setLocationId(e.target.value)}
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-4 py-3 text-base text-white focus:outline-none focus:border-[#38bdf8] cursor-pointer"
                    >
                      {LOCATION_OPTIONS.map((loc) => (
                        <option key={loc.id} value={loc.id} className="bg-[#071220] text-white">
                          {loc.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Username
                    </label>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      required
                      autoComplete="username"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-4 py-3 text-base text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder={`Enter ${selectedPortal.name} username`}
                    />
                  </div>
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label className="block text-xs font-medium text-[#adc2d8]">
                        Password
                      </label>
                      <button
                        type="button"
                        onClick={() => switchAuthMode('forgot')}
                        className="text-xs text-[#7dd3fc] hover:text-white cursor-pointer"
                      >
                        Forgot Password?
                      </button>
                    </div>
                    <input
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      autoComplete="current-password"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-4 py-3 text-base text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="Enter password"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={submitting || cooldown > 0}
                    className="w-full flex items-center justify-center gap-2 rounded-lg bg-[#0ea5e9] hover:bg-[#38bdf8] disabled:bg-[#1e3a5f] disabled:text-[#89a5c2] text-[#031221] font-semibold py-3 text-base transition-colors cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Lock className="w-4 h-4" />
                    {cooldown > 0
                      ? `Rate-limited — wait ${cooldown}s`
                      : submitting
                        ? 'Checking with ShieldX...'
                        : 'Sign In'}
                  </button>
                  {selectedPortalId === 'net-banking' && (
                    <div className="text-center text-xs text-[#8ea8c2]">
                      New customer?{' '}
                      <button
                        type="button"
                        onClick={() => switchAuthMode('register')}
                        className="text-[#7dd3fc] hover:text-white font-medium cursor-pointer"
                      >
                        Register for Customer Banking
                      </button>
                    </div>
                  )}
                </form>
              )}

              {/* Register Form */}
              {authMode === 'register' && (
                <form onSubmit={handleRegister} className="mt-5 space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Username
                    </label>
                    <input
                      type="text"
                      value={regUsername}
                      onChange={(e) => setRegUsername(e.target.value)}
                      required
                      minLength={3}
                      maxLength={32}
                      autoComplete="username"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="Choose a username (e.g., john.doe)"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Email Address
                    </label>
                    <input
                      type="email"
                      value={regEmail}
                      onChange={(e) => setRegEmail(e.target.value)}
                      required
                      autoComplete="email"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="you@example.com"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Mobile Number
                    </label>
                    <input
                      type="tel"
                      value={regMobile}
                      onChange={(e) => setRegMobile(e.target.value)}
                      required
                      minLength={10}
                      maxLength={16}
                      autoComplete="tel"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="+919876543210"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Password
                    </label>
                    <input
                      type="password"
                      value={regPassword}
                      onChange={(e) => setRegPassword(e.target.value)}
                      required
                      minLength={6}
                      maxLength={128}
                      autoComplete="new-password"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="At least 6 characters"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full flex items-center justify-center gap-2 rounded-lg bg-[#0ea5e9] hover:bg-[#38bdf8] disabled:bg-[#1e3a5f] disabled:text-[#89a5c2] text-[#031221] font-semibold py-2.5 text-sm transition-colors cursor-pointer disabled:cursor-not-allowed"
                  >
                    <UserPlus className="w-4 h-4" />
                    {submitting ? 'Creating Account...' : 'Create Account'}
                  </button>
                </form>
              )}

              {/* Forgot Password Form + I'm Not a Robot CAPTCHA */}
              {authMode === 'forgot' && (
                <form onSubmit={handleForgotPassword} className="mt-5 space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Registered Username
                    </label>
                    <input
                      type="text"
                      value={fpUsername}
                      onChange={(e) => setFpUsername(e.target.value)}
                      required
                      autoComplete="username"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="Enter your username"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      Registered Email
                    </label>
                    <input
                      type="email"
                      value={fpEmail}
                      onChange={(e) => setFpEmail(e.target.value)}
                      required
                      autoComplete="email"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="Enter your registered email"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#adc2d8] mb-1.5">
                      New Password
                    </label>
                    <input
                      type="password"
                      value={fpNewPassword}
                      onChange={(e) => setFpNewPassword(e.target.value)}
                      required
                      minLength={6}
                      maxLength={128}
                      autoComplete="new-password"
                      className="w-full rounded-lg border border-white/15 bg-[#071220] px-3.5 py-2.5 text-sm text-white placeholder-[#56718e] focus:outline-none focus:border-[#38bdf8]"
                      placeholder="At least 6 characters"
                    />
                  </div>

                  {/* Server-verified "I'm Not a Robot" CAPTCHA */}
                  <div className="rounded-lg border border-white/15 bg-[#071220] p-3.5 space-y-3">
                    <label className="flex items-center justify-between gap-3 cursor-pointer select-none">
                      <span className="flex items-center gap-2.5 text-sm text-white">
                        <input
                          type="checkbox"
                          checked={notRobotChecked}
                          onChange={(e) => handleRobotToggle(e.target.checked)}
                          className="w-4 h-4 accent-[#0ea5e9] cursor-pointer"
                        />
                        I&apos;m not a robot
                      </span>
                      <span className="text-[13px] font-mono text-[#7dd3fc]">CAPTCHA</span>
                    </label>

                    {notRobotChecked && (
                      <div className="border-t border-white/10 pt-3 flex items-center gap-2.5">
                        <div className="flex-1 text-xs text-[#cbdbe9]">
                          {captchaLoading
                            ? 'Loading verification...'
                            : captcha
                              ? `Verify: ${captcha.question}`
                              : 'Verification unavailable'}
                        </div>
                        <input
                          type="text"
                          inputMode="numeric"
                          aria-label="CAPTCHA answer"
                          value={captchaAnswer}
                          onChange={(e) => setCaptchaAnswer(e.target.value)}
                          placeholder="Answer"
                          className="w-24 rounded-md border border-white/20 bg-[#0c1d33] px-2.5 py-1.5 text-sm text-white font-mono text-center focus:outline-none focus:border-[#38bdf8]"
                        />
                        <button
                          type="button"
                          onClick={fetchCaptcha}
                          title="New challenge"
                          className="p-1.5 rounded-md border border-white/15 text-[#9cb4cc] hover:text-white hover:border-[#38bdf8]/60 cursor-pointer"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={submitting || !notRobotChecked || !captcha || !captchaAnswer.trim()}
                    className="w-full flex items-center justify-center gap-2 rounded-lg bg-[#0ea5e9] hover:bg-[#38bdf8] disabled:bg-[#1e3a5f] disabled:text-[#89a5c2] text-[#031221] font-semibold py-2.5 text-sm transition-colors cursor-pointer disabled:cursor-not-allowed"
                  >
                    <KeyRound className="w-4 h-4" />
                    {submitting ? 'Resetting Password...' : 'Reset Password'}
                  </button>
                </form>
              )}
            </div>

            {/* Compact Live Detections Reference */}
            <div className="border-t border-white/10 pt-5 text-sm text-[#9cb4cc] grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2">
              <div className="col-span-full font-semibold text-white">Live Detections</div>
              <div>· 1–2 wrong tries → <span className="text-[#7dd3fc]">ALLOW</span></div>
              <div>· 3–4 wrong tries → <span className="text-[#fbbf24]">RATE_LIMIT</span></div>
              <div>· 5+ wrong tries → <span className="text-[#ff6b81]">BLOCK_IP</span></div>
              <div>· City jump (same user) → <span className="text-[#fbbf24]">RATE_LIMIT</span> / <span className="text-[#ff6b81]">BLOCK_IP</span></div>
              <div className="col-span-full">· Restricted page access → <span className="text-[#ff6b81]">BLOCK_IP</span></div>
            </div>
          </div>
        ) : (
          /* Authenticated Banking Portal Workspace */
          <div className="w-full max-w-[1400px] max-h-[calc(100vh-128px)] overflow-y-auto cyber-scroll rounded-xl border border-white/12 bg-[#0c1d33] p-8 sm:p-10 lg:p-12 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-[#6ee7b7]">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Authenticated via {session.portalName}</span>
                </div>
                <h1 className="text-2xl font-semibold text-white mt-1">
                  Welcome, {session.username}
                </h1>
                <div className="text-xs text-[#94adc7] mt-0.5 font-mono">
                  {session.role} · Client IP {session.clientIp} · {selectedLocation.label}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSession(null);
                  setExportStatus(null);
                }}
                className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-white/15 text-xs text-[#c7d9ea] hover:border-white/35 hover:text-white cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="rounded-lg border border-white/10 bg-[#081525] p-4">
                <div className="text-xs text-[#8aa5c0]">Primary Vault Balance</div>
                <div className="text-2xl font-semibold text-white mt-1 tabular-nums">₹48,25,400</div>
              </div>
              <div className="rounded-lg border border-white/10 bg-[#081525] p-4">
                <div className="text-xs text-[#8aa5c0]">Pending Transfers</div>
                <div className="text-2xl font-semibold text-white mt-1 tabular-nums">3</div>
              </div>
              <div className="rounded-lg border border-white/10 bg-[#081525] p-4">
                <div className="text-xs text-[#8aa5c0]">Security Guard</div>
                <div className="text-2xl font-semibold text-[#6ee7b7] mt-1">Active</div>
              </div>
            </div>

            {/* Data Export Trigger for Unusual Data Transfer Demo */}
            <div className="rounded-lg border border-white/10 bg-[#081525] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">Report & Ledger Exports</h2>
                  <p className="text-xs text-[#8ea8c2] mt-0.5">
                    Large exports are evaluated by ShieldX before download completes.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-4">
                  <select
                    aria-label="Export location"
                    value={locationId}
                    onChange={(e) => setLocationId(e.target.value)}
                    className="rounded-md border border-white/15 bg-[#0c1d33] px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-[#38bdf8] cursor-pointer"
                  >
                    {LOCATION_OPTIONS.map((loc) => (
                      <option key={loc.id} value={loc.id} className="bg-[#071220] text-white">
                        {loc.label}
                      </option>
                    ))}
                  </select>
                  <label className="flex items-center gap-2 text-xs text-[#cbdbe9] cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={offHours}
                      onChange={(e) => setOffHours(e.target.checked)}
                      className="accent-[#38bdf8]"
                    />
                    Simulate off-hours window
                  </label>
                </div>
              </div>

              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => handleExport('statement')}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg border border-[#38bdf8]/45 bg-[#38bdf8]/10 text-xs font-medium text-[#bae6fd] hover:bg-[#38bdf8]/20 cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  Download Monthly Statement (12 MB)
                </button>
                <button
                  type="button"
                  onClick={() => handleExport('bulk_ledger')}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg border border-[#f59e0b]/55 bg-[#f59e0b]/10 text-xs font-medium text-[#fde68a] hover:bg-[#f59e0b]/20 cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  Export Full Customer Ledger (850 MB)
                </button>
              </div>

              {exportStatus && (
                <div className="rounded-md border border-white/15 bg-[#0c1d33] px-3.5 py-2.5 text-xs font-mono text-[#e2e8f0]">
                  {exportStatus}
                </div>
              )}
            </div>

            {/* Restricted Banking Pages Trigger for Unauthorized Access Demo */}
            <div className="rounded-lg border border-white/10 bg-[#081525] p-5 space-y-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Restricted Resources</h2>
                <p className="text-xs text-[#8ea8c2] mt-0.5">
                  Role-protected pages checked by ShieldX. Trying a page above your role triggers Unauthorized Access.
                </p>
              </div>
              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  onClick={() => handleRestrictedAccess('/teller/console')}
                  className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-white/15 bg-[#0c1d33] text-xs font-mono text-[#cbdbe9] hover:border-[#38bdf8]/60 hover:text-white cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 text-[#38bdf8]" />
                  /teller/console
                </button>
                <button
                  type="button"
                  onClick={() => handleRestrictedAccess('/wire/approve')}
                  className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-white/15 bg-[#0c1d33] text-xs font-mono text-[#cbdbe9] hover:border-[#f59e0b]/60 hover:text-white cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 text-[#fbbf24]" />
                  /wire/approve
                </button>
                <button
                  type="button"
                  onClick={() => handleRestrictedAccess('/admin/settings')}
                  className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-[#ff4d6d]/35 bg-[#ff4d6d]/10 text-xs font-mono text-[#ffc2cd] hover:border-[#ff4d6d]/70 hover:text-white cursor-pointer"
                >
                  <ShieldBan className="w-3.5 h-3.5 text-[#ff4d6d]" />
                  /admin/settings
                </button>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
};
