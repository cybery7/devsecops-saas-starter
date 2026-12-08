import crypto from 'node:crypto';
import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 4000);
const jwtSecret =
  process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 32
    ? process.env.JWT_SECRET
    : crypto.randomBytes(32).toString('hex');

const { app } = createApp({
  jwtSecret,
  jwtTtlSeconds: Number(process.env.JWT_TTL_SECONDS ?? 3600),
});

app.listen(port, '0.0.0.0', () => {
  console.log(`DevSecOps SaaS Starter listening on http://localhost:${port}`);
});
