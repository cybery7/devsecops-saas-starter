import type { NextFunction, Request, Response } from 'express';
import { type AuditLogger } from '../security/audit.js';
import { type Role, type TokenPayload, verifyJwt } from '../security/jwt.js';

declare global {
  namespace Express {
    interface Request {
      user?: TokenPayload;
    }
  }
}

export function authenticate(jwtSecret: string, audit: AuditLogger) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      audit.log({
        action: 'auth.missing_token',
        ip: req.ip,
        requestId: req.requestId,
        outcome: 'denied',
      });
      res.status(401).json({ error: 'Missing Bearer token.' });
      return;
    }

    const token = authHeader.slice(7).trim();
    const payload = verifyJwt(token, jwtSecret);
    if (!payload) {
      audit.log({
        action: 'auth.invalid_token',
        ip: req.ip,
        requestId: req.requestId,
        outcome: 'denied',
      });
      res.status(401).json({ error: 'Invalid or expired token.' });
      return;
    }

    req.user = payload;
    next();
  };
}

export function requireRole(allowed: Role[], audit: AuditLogger) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    if (!allowed.includes(req.user.role)) {
      audit.log({
        action: 'rbac.forbidden',
        actorId: req.user.sub,
        actorRole: req.user.role,
        ip: req.ip,
        requestId: req.requestId,
        outcome: 'denied',
        meta: { path: req.path, requiredRoles: allowed },
      });
      res.status(403).json({ error: 'Insufficient permissions.' });
      return;
    }

    next();
  };
}
