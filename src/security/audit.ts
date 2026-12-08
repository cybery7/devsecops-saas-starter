export interface AuditEvent {
  timestamp: string;
  action: string;
  actorId?: string;
  actorRole?: string;
  ip?: string;
  requestId?: string;
  outcome: 'success' | 'denied' | 'failure';
  meta?: Record<string, unknown>;
}

export class AuditLogger {
  private readonly events: AuditEvent[] = [];

  log(event: Omit<AuditEvent, 'timestamp'>): AuditEvent {
    const entry: AuditEvent = {
      timestamp: new Date().toISOString(),
      ...event,
    };
    this.events.push(entry);
    if (this.events.length > 500) {
      this.events.shift();
    }
    if (process.env.NODE_ENV !== 'test') {
      console.log(JSON.stringify({ type: 'audit', ...entry }));
    }
    return entry;
  }

  recent(limit = 50): AuditEvent[] {
    return this.events.slice(-limit).reverse();
  }
}
