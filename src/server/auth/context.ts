import type { NextRequest } from 'next/server';
import { getRequestToken, getSessionUser, touchSession } from './sessions';
import type { SessionUser } from './sessions';

export type { SessionUser };

const SESSION_TOUCH_INTERVAL_MS = 5 * 60 * 1000;

/** Resolve the current authenticated user from the session cookie, if any. */
export function currentUser(req: NextRequest): SessionUser | null {
  const token = getRequestToken(req);
  if (!token) return null;
  const session = getSessionUser(token);
  if (!session) return null;
  const lastSeenMs = session.lastSeenAt ? Date.parse(session.lastSeenAt) : NaN;
  if (!Number.isFinite(lastSeenMs) || Date.now() - lastSeenMs > SESSION_TOUCH_INTERVAL_MS) {
    touchSession(session.sessionId);
  }
  return session;
}
