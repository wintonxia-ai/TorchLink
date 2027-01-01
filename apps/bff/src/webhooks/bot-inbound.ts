import { randomUUID } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { hash, open, readKey } from '../crypto/inbound-url';
import type { Delivery, Operation, Result, WebhookStore } from '../store/bot-inbound-webhooks';
import { isValidResendProviderId } from '../utils/attachment-security';
import { Deadline, cancellationMs, target } from './inbound-target';

const id = /^[A-Za-z0-9_-]{1,128}$/;
const time = /^\d{4}-\d{2}-\d{2}[ T](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:0\d|1[0-4])(?::?[0-5]\d)?)$/;
function validTime(value: unknown) {
  if (typeof value !== 'string' || value.length > 32 || !time.test(value)) return false;
  const day = value.slice(0, 10);
  const date = new Date(`${day}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

const testId = () => `test_${randomUUID()}`;

function failure(error: unknown, limit: Deadline): Result['lastErrorCategory'] {
  if (limit.signal.aborted) return 'timeout';
  switch (error) {
    case 'key':
    case 'policy':
    case 'dns':
    case 'tls':
    case 'timeout':
      return error;
    default:
      return 'network';
  }
}

export class BotInbound {
  private active = new Map<Deadline, string>();
  private pending = new Map<Delivery, { timer: NodeJS.Timeout; expires: number }>();
  private control?: { botId: string; limit: Deadline };
  private closed = false;
  dropped = 0;

  private resolvers: Resolver[] = [];

  constructor(private db: WebhookStore, private ready: () => boolean) {
    // Windows resolver construction can block unrelated PG callbacks during a burst.
    try {
      if (ready()) {
        for (let i = 0; i < 5; i++) this.resolvers.push(new Resolver({ tries: 1 }));
      }
    } catch {
      // A missing resolver will be constructed on demand under the attempt deadline.
    }
  }

  tryOffer(item: Delivery) {
    const { key, messageId, threadId, times } = item;
    if (this.closed || !id.test(key[3]) || !id.test(threadId) || !/^msg_in_[a-f0-9]{12}$/.test(messageId) ||
        !key.every(value => value && value.length <= 128) || !/^[1-9]\d{0,18}$/.test(item.epoch) ||
        !isValidResendProviderId(item.provider) || times.length < 2 || times.length > 3 || !times.every(validTime)) return;
    if (this.active.size < 4) this.start(item);
    else if (this.pending.size < 32) {
      const timer = setTimeout(() => {
        this.pending.delete(item);
        this.dropped++;
      }, cancellationMs);
      this.pending.set(item, { timer, expires: performance.now() + cancellationMs });
    } else this.dropped++;
  }

  private start(delivery: Delivery) {
    const limit = new Deadline();
    this.active.set(limit, delivery.key[3]);
    setImmediate(async () => {
      try {
        limit.check();
        await this.send({ key: delivery.key, delivery }, limit);
      } catch {
        this.dropped++;
      } finally {
        limit.cancel();
        this.active.delete(limit);
        for (const [next, { timer, expires }] of this.pending) {
          clearTimeout(timer);
          this.pending.delete(next);
          if (performance.now() < expires) {
            this.start(next);
            break;
          }
          this.dropped++;
        }
      }
    });
  }

  cancel(botId?: string) {
    for (const [item, { timer }] of this.pending) {
      if (botId && item.key[3] !== botId) continue;
      clearTimeout(timer);
      this.pending.delete(item);
    }
    for (const [limit, bot] of this.active) if (!botId || botId === bot) limit.invalidate();
    if (!botId || this.control?.botId === botId) this.control?.limit.invalidate();
  }

  close() {
    this.closed = true;
    this.resolvers.length = 0;
    this.cancel();
    return this.db.close();
  }

  async manage(op: Operation, url?: string) {
    const exclusive = op.method === 'PUT' || op.method === 'POST';
    if (exclusive && this.control) throw 429;
    const limit = new Deadline();
    if (exclusive) this.control = { botId: op.key[3], limit };
    try {
      if (this.closed || (exclusive && !this.ready())) throw 503;
      if (op.method === 'POST') return await this.send(op, limit);
      if (url !== undefined) {
        await this.db.run(op, this.ready(), limit.signal, limit.end);
        try {
          await target(url, limit, undefined, undefined, this.resolvers);
          op.save = { url, secret: await readKey(limit.signal) };
        } catch (error) {
          throw error === 'policy' || error === 'dns' ? 422 : 503;
        }
      }
      limit.check();
      const state = await this.db.run(op, this.ready(), limit.signal, limit.end);
      if (op.method !== 'GET') this.cancel(op.key[3]);
      return state;
    } finally {
      limit.cancel();
      if (exclusive) this.control = undefined;
    }
  }

  private async send(op: Operation, limit: Deadline) {
    const { key, delivery } = op;
    const botId = key[3];
    op.attempt = randomUUID();
    const state = await this.db.run(op, this.ready(), limit.signal, limit.end);
    op.revision = state.revision;
    op.fingerprint = hash([...state.binding, state.box]);
    const event = delivery ? 'mail.inbound' : 'mail.webhook_test';
    const body = JSON.stringify({
      event,
      botId,
      threadId: delivery ? delivery.threadId : testId(),
      messageId: delivery ? delivery.messageId : testId(),
      receivedAtIso: delivery ? state.receivedAtIso : new Date().toISOString(),
      deliveryId: delivery
        ? `whd_${hash([event, ...key.slice(0, 3), 'resend', delivery.provider, botId])}`
        : testId(),
    });
    try {
      limit.check();
      const url = open(state.box, await readKey(limit.signal), state.binding);
      const status = await target(url, limit, body, async () => {
        const currentKey = await readKey(limit.signal);
        if (open(state.box, currentKey, state.binding) !== url) throw 'key';
        limit.check();
        await this.db.run(op, this.ready(), limit.signal, limit.end);
      }, this.resolvers);
      limit.check();
      if (!status) throw 'network';
      op.result = {
        lastStatus: status,
        lastErrorCategory: status >= 400 ? 'http' : status >= 300 ? 'redirect' : null,
      };
    } catch (error) {
      if (typeof error === 'number') throw error;
      op.result = { lastStatus: null, lastErrorCategory: failure(error, limit) };
    } finally {
      limit.cancel();
    }
    if (this.closed) throw 503;
    return this.db.run(op, this.ready(), limit.result.signal);
  }
}
