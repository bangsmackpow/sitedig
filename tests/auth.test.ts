import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDb, resetDbForTests } from '../src/server/db';
import { hashPassword, needsRehash, verifyPassword, validatePasswordStrength } from '../src/server/auth/passwords';
import { createSession, getSessionUser, revokeAllUserSessions, sessionCookieName } from '../src/server/auth/sessions';
import { countActiveAdmins, createUser, getUserByEmail, getUserById, setStripeCustomerId, updateUserStatus } from '../src/server/users';
import { grantEntitlement, revokeEntitlement, isPremium, canUseModule, hasEntitlement, PREMIUM_KEY } from '../src/server/entitlements';
import { register, login, requestPasswordReset, resetPassword } from '../src/server/auth/service';
import { createEmailToken, consumeEmailToken } from '../src/server/email/tokens';
import { applySubscriptionState, hasActiveSubscription } from '../src/server/billing/stripe';
import { requestAccountDeletion } from '../src/server/account';
import { createMailer } from '../src/server/email/mailer';
import { newCsrfToken } from '../src/server/auth/sessions';
import { auditLog, listAuditLog } from '../src/server/audit';

vi.mock('nodemailer', () => {
  const sendMail = vi.fn().mockResolvedValue({ messageId: 'test' });
  return {
    default: {
      createTransport: () => ({ sendMail }),
    },
  };
});

vi.mock('stripe', () => {
  const subscriptions = {
    update: vi.fn().mockResolvedValue({ id: 'sub_mock', status: 'canceled' }),
    retrieve: vi.fn(),
  };
  return {
    default: class {
      subscriptions = subscriptions;
      checkout = { sessions: { create: vi.fn() } };
      billingPortal = { sessions: { create: vi.fn() } };
    },
  };
});

let dbPath: string;

beforeAll(() => {
  dbPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sitedig-test-')), 'test.sqlite');
  process.env.DB_PATH = dbPath;
  process.env.DEPLOYMENT_MODE = 'self-hosted';
  // SMTP configured so self-hosted registration/password-reset paths are exercised;
  // nodemailer is mocked so nothing is actually sent.
  process.env.SMTP_HOST = 'smtp.example.test';
  process.env.SMTP_FROM = 'noreply@example.test';
  process.env.APP_BASE_URL = 'http://localhost:3000';
  // Stripe "configured" for account-deletion subscription cancel path (client is mocked).
  process.env.STRIPE_SECRET_KEY = 'sk_test_123';
  process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_123';
  process.env.STRIPE_PRICE_ID = 'price_test_123';
});

beforeEach(() => {
  resetDbForTests();
});

afterAll(() => {
  resetDbForTests();
  fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
});

describe('passwords', () => {
  it('hashes and verifies a password with scrypt$2$ and supports legacy scrypt$1$ rehash on login', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(hash).toMatch(/^scrypt\$2\$/);
    expect(hash).not.toContain('correct horse');
    expect(needsRehash(hash)).toBe(false);
    await expect(verifyPassword('correct horse battery staple', hash)).resolves.toBe(true);
    await expect(verifyPassword('wrong password 123', hash)).resolves.toBe(false);

    // Verify legacy scrypt$1$ hash and transparent rehash on login
    const { scryptSync } = await import('node:crypto');
    const legacySalt = '00112233445566778899aabbccddeeff';
    const legacyDerived = scryptSync('legacy secret password', legacySalt, 64).toString('hex');
    const legacyHash = `scrypt$1$${legacySalt}$${legacyDerived}`;
    expect(needsRehash(legacyHash)).toBe(true);
    await expect(verifyPassword('legacy secret password', legacyHash)).resolves.toBe(true);

    const user = createUser({ email: 'legacy@example.com', passwordHash: legacyHash, verified: true });
    const loggedIn = await login(user.email, 'legacy secret password');
    expect(loggedIn.password_hash).toMatch(/^scrypt\$2\$/);
    expect(getUserById(user.id)?.password_hash).toMatch(/^scrypt\$2\$/);
  });

  it('rejects malformed stored hashes', async () => {
    await expect(verifyPassword('anything', 'garbage')).resolves.toBe(false);
    await expect(verifyPassword('anything', '')).resolves.toBe(false);
  });

  it('enforces a minimum password length', () => {
    expect(validatePasswordStrength('short')).not.toBeNull();
    expect(validatePasswordStrength('this is at least 12 chars')).toBeNull();
  });
});

describe('users', () => {
  it('creates, finds, and normalizes emails', async () => {
    const user = createUser({ email: '  Alice@Example.COM ', passwordHash: 'x', verified: true });
    expect(user.email_normalized).toBe('alice@example.com');
    expect(getUserByEmail('ALICE@example.com')).toBeTruthy();
    expect(getUserById(user.id)?.email).toBe('  Alice@Example.COM ');
  });

  it('returns null for unknown users', () => {
    expect(getUserByEmail('nobody@example.com')).toBeNull();
    expect(getUserById(9999)).toBeNull();
  });

  it('counts other active admins for last-admin protection', () => {
    const first = createUser({ email: 'admin1@example.com', passwordHash: 'x', role: 'admin', verified: true });
    const second = createUser({ email: 'admin2@example.com', passwordHash: 'x', role: 'admin', verified: true });
    expect(countActiveAdmins(first.id)).toBe(1);
    updateUserStatus(second.id, 'disabled');
    expect(countActiveAdmins(first.id)).toBe(0);
  });
});

describe('sessions', () => {
  it('creates a session that resolves to the user and revokes', () => {
    const user = createUser({ email: 'bob@example.com', passwordHash: 'x', verified: true });
    const { token } = createSession(user.id);
    const session = getSessionUser(token);
    expect(session?.user.id).toBe(user.id);
    expect(session?.sessionId).toBeGreaterThan(0);
    revokeAllUserSessions(user.id);
    expect(getSessionUser(token)).toBeNull();
  });

  it('rejects disabled users', () => {
    const user = createUser({ email: 'carol@example.com', passwordHash: 'x', verified: true });
    const { token } = createSession(user.id);
    updateUserStatus(user.id, 'disabled');
    expect(getSessionUser(token)).toBeNull();
  });

  it('expires sessions after the idle window', () => {
    const user = createUser({ email: 'idle@example.com', passwordHash: 'x', verified: true });
    const { token } = createSession(user.id);
    getDb()
      .prepare('UPDATE sessions SET last_seen_at = ? WHERE user_id = ?')
      .run(new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(), user.id);
    expect(getSessionUser(token)).toBeNull();
  });

  it('enforces absolute session expiry even when last_seen_at is fresh', () => {
    const user = createUser({ email: 'expired@example.com', passwordHash: 'x', verified: true });
    const { token } = createSession(user.id);
    const now = new Date().toISOString();
    const past = new Date(Date.now() - 60_000).toISOString();
    getDb()
      .prepare('UPDATE sessions SET expires_at = ?, last_seen_at = ? WHERE user_id = ?')
      .run(past, now, user.id);
    expect(getSessionUser(token)).toBeNull();
  });

  it('uses a single canonical cookie name regardless of secure context', () => {
    expect(sessionCookieName()).toBe('sitedig_session');
  });
});

describe('auth service', () => {
  it('registers, logs in, verifies email, resets password', async () => {
    const { user, needsVerification } = await register('dave@example.com', 'super secret password 1');
    expect(needsVerification).toBe(false); // self-hosted, no SMTP

    const loginUser = await login('dave@example.com', 'super secret password 1');
    expect(loginUser.id).toBe(user.id);

    await expect(login('dave@example.com', 'wrong password 999')).rejects.toMatchObject({ status: 401 });

    // email verification token flow (hosted-style)
    const token = createEmailToken(user.id, 'email_verify');
    expect(consumeEmailToken(user.id, 'email_verify', token)).toBe(true);
    expect(consumeEmailToken(user.id, 'email_verify', token)).toBe(false); // one-time use

    // password reset flow (token issued directly; SMTP path is tested separately)
    const resetToken = createEmailToken(user.id, 'password_reset');
    await resetPassword(user.id, resetToken, 'a new much longer password');
    await expect(login('dave@example.com', 'a new much longer password')).resolves.toBeTruthy();
    await expect(login('dave@example.com', 'super secret password 1')).rejects.toMatchObject({ status: 401 });
  });

  it('rejects duplicate emails', async () => {
    await register('dup@example.com', 'first password 1234');
    await expect(register('DUP@example.com', 'second password 1234')).rejects.toMatchObject({ status: 409 });
  });

  it('rejects weak passwords at registration', async () => {
    await expect(register('weak@example.com', 'short')).rejects.toMatchObject({ status: 400 });
  });

  it('does not reveal account existence on password reset (anti-enumeration)', async () => {
    await expect(requestPasswordReset('ghost@example.com')).resolves.toBeUndefined();
  });

  it('rejects an invalid reset token', async () => {
    const user = createUser({ email: 'tokenbad@example.com', passwordHash: 'x', verified: true });
    await expect(resetPassword(user.id, 'not-a-real-token', 'a new much longer password')).rejects.toMatchObject({ status: 400 });
  });
});

describe('entitlements', () => {
  it('grants and revokes premium', async () => {
    const user = createUser({ email: 'ent@example.com', passwordHash: 'x', verified: true });
    expect(isPremium(user)).toBe(false);

    grantEntitlement({ userId: user.id, key: PREMIUM_KEY, source: 'admin', createdByUserId: user.id });
    expect(isPremium(getUserById(user.id)!)).toBe(true);
    expect(hasEntitlement(user.id, PREMIUM_KEY)).toBe(true);

    revokeEntitlement({ userId: user.id, key: PREMIUM_KEY, source: 'admin' });
    expect(isPremium(getUserById(user.id)!)).toBe(false);
  });

  it('treats admins as premium', async () => {
    const admin = createUser({ email: 'admin-ent@example.com', passwordHash: 'x', role: 'admin', verified: true });
    expect(isPremium(admin)).toBe(true);
  });

  it('canUseModule respects deployment ceiling and premium', async () => {
    const user = createUser({ email: 'mod@example.com', passwordHash: 'x', verified: true });
    const deployed = new Set(['asset-discovery', 'vuln-scan'] as const);

    expect(canUseModule(user.id, user, 'asset-discovery', deployed)).toBe(false);
    expect(canUseModule(user.id, user, 'cve-context', deployed)).toBe(false); // not in ceiling

    grantEntitlement({ userId: user.id, key: PREMIUM_KEY, source: 'admin' });
    expect(canUseModule(user.id, getUserById(user.id)!, 'asset-discovery', deployed)).toBe(true);
    expect(canUseModule(user.id, getUserById(user.id)!, 'cve-context', deployed)).toBe(false);
  });
});

describe('billing sync', () => {
  it('synchronizes subscription state to entitlements', () => {
    const user = createUser({ email: 'bill@example.com', passwordHash: 'x', verified: true });
    setStripeCustomerId(user.id, 'cus_test_1');

    applySubscriptionState({
      id: 'sub_test_1',
      customer: 'cus_test_1',
      status: 'active',
      current_period_start: Math.floor(Date.now() / 1000) - 1000,
      current_period_end: Math.floor(Date.now() / 1000) + 1000,
      cancel_at_period_end: false,
      items: { data: [{ price: { id: 'price_test_1' } }] },
    });

    expect(hasActiveSubscription(user.id)).toBe(true);
    expect(isPremium(getUserById(user.id)!)).toBe(true);
    expect(getUserById(user.id)?.stripe_customer_id).toBe('cus_test_1');

    applySubscriptionState({
      id: 'sub_test_1',
      customer: 'cus_test_1',
      status: 'unpaid',
      items: { data: [{ price: { id: 'price_test_1' } }] },
    });

    expect(hasActiveSubscription(user.id)).toBe(false);
    expect(isPremium(getUserById(user.id)!)).toBe(false);
  });

  it('keeps premium during past_due but revokes on incomplete_expired', () => {
    const user = createUser({ email: 'bill2@example.com', passwordHash: 'x', verified: true });
    setStripeCustomerId(user.id, 'cus_test_2');

    applySubscriptionState({ id: 'sub_test_2', customer: 'cus_test_2', status: 'past_due', items: { data: [] } });
    expect(isPremium(getUserById(user.id)!)).toBe(true);

    applySubscriptionState({ id: 'sub_test_2', customer: 'cus_test_2', status: 'incomplete_expired', items: { data: [] } });
    expect(isPremium(getUserById(user.id)!)).toBe(false);
  });
});

describe('account deletion', () => {
  it('hard-deletes users without an active subscription', async () => {
    const user = createUser({ email: 'del@example.com', passwordHash: 'x', verified: true });
    await requestAccountDeletion(user.id);
    expect(getUserById(user.id)).toBeNull();
  });

  it('marks deletion_pending when a subscription is active, then deletes after it lapses', async () => {
    const user = createUser({ email: 'del2@example.com', passwordHash: 'x', verified: true });
    setStripeCustomerId(user.id, 'cus_test_3');
    applySubscriptionState({ id: 'sub_test_3', customer: 'cus_test_3', status: 'active', items: { data: [] } });
    await requestAccountDeletion(user.id);
    expect(getUserById(user.id)?.status).toBe('deletion_pending');

    applySubscriptionState({ id: 'sub_test_3', customer: 'cus_test_3', status: 'canceled', items: { data: [] } });
    const { completeDeletionIfDue } = await import('../src/server/account');
    completeDeletionIfDue(user.id);
    expect(getUserById(user.id)).toBeNull();
  });
});

describe('mailer', () => {
  it('raises a clear error when email delivery is not configured', async () => {
    const savedHost = process.env.SMTP_HOST;
    const savedFrom = process.env.SMTP_FROM;
    delete process.env.SMTP_HOST;
    delete process.env.SMTP_FROM;
    try {
      const mailer = createMailer();
      await expect(mailer.send({ to: 'x@example.com', subject: 'hi', text: 'hi' })).rejects.toThrow('Email delivery is not configured');
    } finally {
      process.env.SMTP_HOST = savedHost;
      process.env.SMTP_FROM = savedFrom;
    }
  });
});

describe('csrf', () => {
  it('creates random tokens', () => {
    const a = newCsrfToken();
    const b = newCsrfToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(a).not.toEqual(b);
  });

  it('verifyOrigin accepts same-origin and forwarded-Host origins, rejects cross-site', async () => {
    const { verifyOrigin } = await import('../src/server/auth/csrf');

    // Same as APP_BASE_URL (http://localhost:3000 in tests)
    const sameOrigin = { method: 'POST', headers: new Headers({ origin: 'http://localhost:3000' }) } as never;
    expect(verifyOrigin(sameOrigin)).toBe(true);

    // Cross-site origin must be rejected
    const crossSite = { method: 'POST', headers: new Headers({ origin: 'https://evil.example' }) } as never;
    expect(verifyOrigin(crossSite)).toBe(false);

    // Reverse-proxy scenario: Origin matches forwarded Host, not APP_BASE_URL
    const viaProxy = {
      method: 'POST',
      headers: new Headers({ origin: 'https://sitedig.example.com', host: 'sitedig.example.com' }),
    } as never;
    expect(verifyOrigin(viaProxy)).toBe(true);

    // Origin that matches neither APP_BASE_URL nor Host must be rejected
    const mismatch = {
      method: 'POST',
      headers: new Headers({ origin: 'https://other.example.com', host: 'sitedig.example.com' }),
    } as never;
    expect(verifyOrigin(mismatch)).toBe(false);

    // Non-mutating methods bypass the check
    const get = { method: 'GET', headers: new Headers() } as never;
    expect(verifyOrigin(get)).toBe(true);
  });
});

describe('audit log', () => {
  it('records and lists events', () => {
    const user = createUser({ email: 'audit@example.com', passwordHash: 'x', verified: true });
    auditLog({ actorUserId: user.id, action: 'test.event', targetUserId: user.id, metadata: { k: 'v' } });
    const events = listAuditLog(10);
    expect(events.length).toBeGreaterThanOrEqual(1);
    expect(events[0].action).toBe('test.event');
  });
});
