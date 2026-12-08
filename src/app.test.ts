import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { signJwt, verifyJwt } from './security/jwt.js';
import { hashPassword, verifyPassword } from './security/password.js';
import { AuditLogger } from './security/audit.js';

describe('Password Hashing (scrypt)', () => {
  it('hashes and verifies passwords safely', async () => {
    const hash = await hashPassword('SuperSecurePass!2026');
    assert.equal(await verifyPassword('SuperSecurePass!2026', hash), true);
    assert.equal(await verifyPassword('WrongPassword', hash), false);
  });
});

describe('JWT Signing & Verification', () => {
  const secret = 'test-secret-key-with-at-least-32-characters-long';

  it('signs and verifies valid HS256 tokens', () => {
    const token = signJwt({ sub: 'u1', email: 'admin@example.com', role: 'admin' }, secret, 60);
    const decoded = verifyJwt(token, secret);
    assert.ok(decoded);
    assert.equal(decoded.sub, 'u1');
    assert.equal(decoded.role, 'admin');
  });

  it('rejects tampered tokens and wrong secrets', () => {
    const token = signJwt({ sub: 'u1', email: 'admin@example.com', role: 'member' }, secret, 60);
    assert.equal(verifyJwt(token, 'wrong-secret'), null);

    const [h, , s] = token.split('.');
    const forgedPayload = Buffer.from(
      JSON.stringify({ sub: 'u1', email: 'admin@example.com', role: 'admin', exp: 9999999999 })
    ).toString('base64url');
    assert.equal(verifyJwt(`${h}.${forgedPayload}.${s}`, secret), null);
  });
});

describe('AuditLogger', () => {
  it('records structured security events', () => {
    process.env.NODE_ENV = 'test';
    const audit = new AuditLogger();
    audit.log({ action: 'rbac.forbidden', actorId: 'u2', actorRole: 'member', outcome: 'denied' });
    const recent = audit.recent(10);
    assert.equal(recent.length, 1);
    assert.equal(recent[0].action, 'rbac.forbidden');
    assert.equal(recent[0].outcome, 'denied');
  });
});
