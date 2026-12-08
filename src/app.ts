import crypto from 'node:crypto';
import express from 'express';
import { authenticate, requireRole } from './middleware/rbac.js';
import { createRateLimiter, requestIdMiddleware, securityHeadersMiddleware } from './middleware/security.js';
import { AuditLogger } from './security/audit.js';
import { type Role, signJwt } from './security/jwt.js';
import { hashPassword, verifyPassword } from './security/password.js';

interface UserRecord {
  id: string;
  email: string;
  passwordHash: string;
  role: Role;
  createdAt: string;
}

export interface AppConfig {
  jwtSecret: string;
  jwtTtlSeconds?: number;
}

export function createApp(config: AppConfig) {
  const app = express();
  app.disable('x-powered-by');

  const users = new Map<string, UserRecord>();
  const audit = new AuditLogger();
  const jwtTtl = config.jwtTtlSeconds ?? 3600;

  app.use(requestIdMiddleware);
  app.use(securityHeadersMiddleware);
  app.use(createRateLimiter(60_000, 120));
  app.use(express.json({ limit: '32kb' }));

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'devsecops-saas-starter' });
  });

  app.post('/api/auth/register', async (req, res) => {
    const { email, password, role } = req.body ?? {};
    if (typeof email !== 'string' || !email.includes('@') || typeof password !== 'string' || password.length < 10) {
      res.status(400).json({ error: 'Valid email and password (min 10 chars) are required.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    if (users.has(normalizedEmail)) {
      res.status(409).json({ error: 'Account already exists.' });
      return;
    }

    // First registered user can bootstrap as admin; subsequent users default to member
    const assignedRole: Role = users.size === 0 && role === 'admin' ? 'admin' : 'member';
    const user: UserRecord = {
      id: crypto.randomUUID(),
      email: normalizedEmail,
      passwordHash: await hashPassword(password),
      role: assignedRole,
      createdAt: new Date().toISOString(),
    };
    users.set(normalizedEmail, user);

    audit.log({
      action: 'auth.register',
      actorId: user.id,
      actorRole: user.role,
      ip: req.ip,
      requestId: req.requestId,
      outcome: 'success',
    });

    const token = signJwt({ sub: user.id, email: user.email, role: user.role }, config.jwtSecret, jwtTtl);
    res.status(201).json({
      user: { id: user.id, email: user.email, role: user.role },
      token,
    });
  });

  app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body ?? {};
    if (typeof email !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const user = users.get(email.trim().toLowerCase());
    if (!user || !(await verifyPassword(password, user.passwordHash))) {
      audit.log({
        action: 'auth.login',
        ip: req.ip,
        requestId: req.requestId,
        outcome: 'denied',
      });
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }

    audit.log({
      action: 'auth.login',
      actorId: user.id,
      actorRole: user.role,
      ip: req.ip,
      requestId: req.requestId,
      outcome: 'success',
    });

    const token = signJwt({ sub: user.id, email: user.email, role: user.role }, config.jwtSecret, jwtTtl);
    res.json({
      user: { id: user.id, email: user.email, role: user.role },
      token,
    });
  });

  app.get('/api/me', authenticate(config.jwtSecret, audit), (req, res) => {
    res.json({ user: req.user });
  });

  app.get(
    '/api/admin/audit-logs',
    authenticate(config.jwtSecret, audit),
    requireRole(['admin'], audit),
    (req, res) => {
      audit.log({
        action: 'admin.view_audit_logs',
        actorId: req.user?.sub,
        actorRole: req.user?.role,
        ip: req.ip,
        requestId: req.requestId,
        outcome: 'success',
      });
      res.json({ events: audit.recent(50) });
    }
  );

  return { app, audit };
}
