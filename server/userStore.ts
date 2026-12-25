import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export interface RegisteredUser {
  id: string;
  username: string; // normalized lowercase
  displayUsername: string;
  email: string; // normalized lowercase
  mobileNumber: string;
  passwordSalt: string;
  passwordHash: string;
  role: 'Customer Banking';
  createdAt: string;
  updatedAt: string;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const USERS_DB_PATH = path.join(DATA_DIR, 'users_db.json');

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MOBILE_RE = /^\+?[0-9]{10,15}$/;

function hashPassword(password: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function verifyPasswordHash(password: string, salt: string, expectedHash: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHash, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

class BankingUserStore {
  private users: RegisteredUser[] = [];

  constructor() {
    this.users = this.loadUsers();
  }

  private loadUsers(): RegisteredUser[] {
    try {
      if (fs.existsSync(USERS_DB_PATH)) {
        const raw = fs.readFileSync(USERS_DB_PATH, 'utf-8');
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed;
        }
      }
    } catch {
      // Start fresh if unreadable
    }
    return [];
  }

  private saveUsers(): void {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(USERS_DB_PATH, JSON.stringify(this.users, null, 2), 'utf-8');
  }

  public isRegisteredUsername(username: string): boolean {
    const norm = username.trim().toLowerCase();
    return this.users.some((u) => u.username === norm);
  }

  public register(input: {
    username: string;
    email: string;
    mobileNumber: string;
    password: string;
  }): { ok: true; user: Omit<RegisteredUser, 'passwordSalt' | 'passwordHash'> } | { ok: false; status: number; message: string } {
    const rawUsername = input.username.trim();
    const normUsername = rawUsername.toLowerCase();
    const normEmail = input.email.trim().toLowerCase();
    const mobileNumber = input.mobileNumber.trim();
    const password = input.password;

    if (!USERNAME_RE.test(rawUsername)) {
      return {
        ok: false,
        status: 400,
        message: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
      };
    }
    if (!EMAIL_RE.test(normEmail)) {
      return {
        ok: false,
        status: 400,
        message: 'Please enter a valid email address.',
      };
    }
    if (!MOBILE_RE.test(mobileNumber)) {
      return {
        ok: false,
        status: 400,
        message: 'Mobile number must contain 10–15 digits, optionally starting with +.',
      };
    }
    if (typeof password !== 'string' || password.length < 6 || password.length > 128) {
      return {
        ok: false,
        status: 400,
        message: 'Password must be between 6 and 128 characters.',
      };
    }

    if (this.users.some((u) => u.username === normUsername)) {
      return {
        ok: false,
        status: 409,
        message: 'That username is already registered. Please sign in or choose another.',
      };
    }
    if (this.users.some((u) => u.email === normEmail)) {
      return {
        ok: false,
        status: 409,
        message: 'An account with that email is already registered.',
      };
    }

    const { salt, hash } = hashPassword(password);
    const now = new Date().toISOString();
    const record: RegisteredUser = {
      id: `usr-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
      username: normUsername,
      displayUsername: rawUsername,
      email: normEmail,
      mobileNumber,
      passwordSalt: salt,
      passwordHash: hash,
      role: 'Customer Banking',
      createdAt: now,
      updatedAt: now,
    };

    this.users.push(record);
    this.saveUsers();

    const { passwordSalt: _s, passwordHash: _h, ...safeUser } = record;
    return { ok: true, user: safeUser };
  }

  public verifyLogin(username: string, password: string): {
    ok: boolean;
    user?: Omit<RegisteredUser, 'passwordSalt' | 'passwordHash'>;
  } {
    const norm = username.trim().toLowerCase();
    const record = this.users.find((u) => u.username === norm);
    if (!record || typeof password !== 'string') {
      return { ok: false };
    }
    const valid = verifyPasswordHash(password, record.passwordSalt, record.passwordHash);
    if (!valid) {
      return { ok: false };
    }
    const { passwordSalt: _s, passwordHash: _h, ...safeUser } = record;
    return { ok: true, user: safeUser };
  }

  public getUser(username: string): Omit<RegisteredUser, 'passwordSalt' | 'passwordHash'> | undefined {
    const record = this.users.find((u) => u.username === username.trim().toLowerCase());
    if (!record) return undefined;
    const { passwordSalt: _s, passwordHash: _h, ...safeUser } = record;
    return safeUser;
  }

  public resetPassword(input: {
    username: string;
    email: string;
    newPassword: string;
  }): { ok: true } | { ok: false; status: number; message: string } {
    const normUsername = input.username.trim().toLowerCase();
    const normEmail = input.email.trim().toLowerCase();
    const newPassword = input.newPassword;

    if (!normUsername || !EMAIL_RE.test(normEmail)) {
      return {
        ok: false,
        status: 400,
        message: 'Please enter a valid username and email address.',
      };
    }
    if (typeof newPassword !== 'string' || newPassword.length < 6 || newPassword.length > 128) {
      return {
        ok: false,
        status: 400,
        message: 'New password must be between 6 and 128 characters.',
      };
    }

    const record = this.users.find(
      (u) => u.username === normUsername && u.email === normEmail
    );
    if (!record) {
      return {
        ok: false,
        status: 404,
        message: 'No registered user matches that username and email.',
      };
    }

    const { salt, hash } = hashPassword(newPassword);
    record.passwordSalt = salt;
    record.passwordHash = hash;
    record.updatedAt = new Date().toISOString();
    this.saveUsers();

    return { ok: true };
  }
}

export const userStore = new BankingUserStore();
