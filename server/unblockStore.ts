import fs from 'fs';
import path from 'path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const REQUESTS_PATH = path.join(DATA_DIR, 'unblock_requests.json');

export interface UnblockRequest {
  id: string;
  ip: string;
  blockKey: string;
  username: string;
  portalName: string;
  reason: string;
  note: string;
  status: 'pending' | 'approved' | 'dismissed';
  createdAt: string;
  resolvedAt?: string;
  incidentId: string;
}

export function readUnblockRequests(): UnblockRequest[] {
  try {
    if (fs.existsSync(REQUESTS_PATH)) {
      return JSON.parse(fs.readFileSync(REQUESTS_PATH, 'utf-8'));
    }
  } catch {
    // Return an empty list if the persistence file is unreadable.
  }
  return [];
}

export function saveUnblockRequests(requests: UnblockRequest[]): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(REQUESTS_PATH, JSON.stringify(requests, null, 2), 'utf-8');
}
