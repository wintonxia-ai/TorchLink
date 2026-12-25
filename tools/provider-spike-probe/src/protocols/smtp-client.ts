import net from 'node:net';
import tls from 'node:tls';
import { executeWriteNoRetry, type SendBudgetGuard } from '../guardrails';

export interface SmtpConnectionOptions {
  host: string;
  port: number;
  tls: boolean;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  rejectUnauthorized?: boolean;
}

export interface SmtpResponse {
  code: number;
  lines: string[];
  raw: string;
}

export interface SmtpEhloResult {
  extensions: string[];
  smtpUtf8: boolean;
  dsn: boolean;
  eightBitMime: boolean;
  maxSizeBytes: number | null;
  rawLines: string[];
}

export type SmtpSubmissionPhase =
  | 'before_rcpt'
  | 'rcpt_accepted'
  | 'data_started'
  | 'data_end_sent'
  | 'final_250_accepted'
  | 'rejected_explicit'
  | 'connection_lost_after_data';

export interface SmtpSendResult {
  outcome: 'accepted_by_provider' | 'in_flight_unknown' | 'rejected';
  honestUiLabel: '邮件服务已受理' | '正在核对，请勿重发' | '发送被明确拒绝';
  phase: SmtpSubmissionPhase;
  finalCode: number | null;
  finalResponse: string | null;
  acceptedRecipients: string[];
  rejectedRecipients: Array<{ recipient: string; code: number; response: string }>;
  errorMessage?: string;
}

export interface SmtpSendEnvelope {
  from: string;
  to: string[];
  cc?: string[];
  dsnNotify?: string;
  dsnRet?: 'FULL' | 'HDRS';
  dsnEnvid?: string;
}

/**
 * Lightweight RFC 5321 / 6531 / 3461 SMTP client built on Node net/tls.
 * Strictly enforces:
 * - Zero retries on write/send (aligned with in_flight_unknown)
 * - SendBudgetGuard (recipient whitelist + MAX_SEND_COUNT + min interval) before transmission
 * - Exact distinction between explicit final 250 ("邮件服务已受理") vs mid-submit disconnect ("正在核对，请勿重发")
 */
export class MinimalSmtpClient {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer = '';
  private queuedLines: string[] = [];
  private waiters: Array<{
    resolve: (line: string) => void;
    reject: (err: Error) => void;
  }> = [];
  private closed = false;
  private readonly connectTimeoutMs: number;
  private readonly cmdTimeoutMs: number;
  greeting = '';

  constructor(private readonly options: SmtpConnectionOptions) {
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
    this.cmdTimeoutMs = options.cmdTimeoutMs ?? 20_000;
  }

  get isClosed(): boolean {
    return this.closed || this.socket === null || this.socket.destroyed;
  }

  async connect(): Promise<SmtpResponse> {
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          socket.destroy();
          reject(new Error(`SMTP connect timeout after ${this.connectTimeoutMs}ms`));
        }
      }, this.connectTimeoutMs);

      const onConnect = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const socket = this.options.tls
        ? tls.connect(
            {
              host: this.options.host,
              port: this.options.port,
              servername: this.options.host,
              rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            },
            onConnect,
          )
        : net.createConnection(
            {
              host: this.options.host,
              port: this.options.port,
            },
            onConnect,
          );

      this.socket = socket;

      socket.on('data', (chunk: Buffer) => {
        this.buffer += chunk.toString('utf8');
        while (true) {
          const idx = this.buffer.indexOf('\r\n');
          if (idx === -1) break;
          const line = this.buffer.slice(0, idx);
          this.buffer = this.buffer.slice(idx + 2);
          if (this.waiters.length > 0) {
            this.waiters.shift()!.resolve(line);
          } else {
            this.queuedLines.push(line);
          }
        }
      });

      socket.on('error', (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        } else {
          this.failAll(err);
        }
      });

      socket.on('close', () => {
        this.closed = true;
        this.failAll(new Error('SMTP connection closed by peer'));
      });
    });

    const resp = await this.readResponse(this.cmdTimeoutMs);
    this.greeting = resp.raw;
    return resp;
  }

  private failAll(err: Error): void {
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(err);
    }
  }

  private readLine(timeoutMs: number): Promise<string> {
    if (this.queuedLines.length > 0) {
      return Promise.resolve(this.queuedLines.shift()!);
    }
    if (this.isClosed) {
      return Promise.reject(new Error('SMTP connection closed'));
    }
    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(entry);
        if (idx !== -1) this.waiters.splice(idx, 1);
        reject(new Error(`SMTP response timeout after ${timeoutMs}ms`));
      }, timeoutMs);

      const entry = {
        resolve: (line: string) => {
          clearTimeout(timer);
          resolve(line);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      this.waiters.push(entry);
    });
  }

  private async readResponse(timeoutMs = this.cmdTimeoutMs): Promise<SmtpResponse> {
    const lines: string[] = [];
    let code = 0;
    while (true) {
      const line = await this.readLine(timeoutMs);
      lines.push(line);
      const match = line.match(/^(\d{3})([ -])(.*)$/);
      if (match) {
        code = Number.parseInt(match[1], 10);
        if (match[2] === ' ') {
          break;
        }
      } else {
        break;
      }
    }
    return {
      code,
      lines,
      raw: lines.join('\r\n'),
    };
  }

  private writeRaw(data: string): Promise<void> {
    if (!this.socket || this.isClosed) {
      return Promise.reject(new Error('SMTP socket not connected'));
    }
    return new Promise((resolve, reject) => {
      this.socket!.write(data, 'utf8', (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  async command(cmd: string): Promise<SmtpResponse> {
    await this.writeRaw(`${cmd}\r\n`);
    return this.readResponse();
  }

  async ehlo(domain = 'torchlink-spike.local'): Promise<SmtpEhloResult> {
    const res = await this.command(`EHLO ${domain}`);
    if (res.code !== 250) {
      throw new Error(`SMTP EHLO failed (${res.code}): ${res.raw}`);
    }
    const extensions: string[] = [];
    let maxSizeBytes: number | null = null;
    for (const line of res.lines.slice(1)) {
      const token = line.replace(/^\d{3}[ -]/, '').trim();
      if (!token) continue;
      extensions.push(token);
      const sizeMatch = token.match(/^SIZE\s+(\d+)$/i);
      if (sizeMatch?.[1]) {
        maxSizeBytes = Number.parseInt(sizeMatch[1], 10);
      }
    }
    const upper = extensions.map((e) => e.toUpperCase());
    return {
      extensions,
      smtpUtf8: upper.some((e) => e === 'SMTPUTF8' || e.startsWith('SMTPUTF8 ')),
      dsn: upper.some((e) => e === 'DSN' || e.startsWith('DSN ')),
      eightBitMime: upper.some((e) => e === '8BITMIME' || e.startsWith('8BITMIME ')),
      maxSizeBytes,
      rawLines: res.lines,
    };
  }

  async authPlain(username: string, password: string): Promise<SmtpResponse> {
    const token = Buffer.from(`\u0000${username}\u0000${password}`, 'utf8').toString('base64');
    return this.command(`AUTH PLAIN ${token}`);
  }

  /**
   * Sends a single RFC 5322 message with strictly 0 retries and hard SendBudgetGuard checks.
   */
  async sendMessage(
    guard: SendBudgetGuard,
    envelope: SmtpSendEnvelope,
    rawMessage: string,
  ): Promise<SmtpSendResult> {
    const allRecipients = [...envelope.to, ...(envelope.cc ?? [])];
    // Mandatory non-bypassable guardrail check BEFORE any SMTP MAIL/RCPT/DATA wire writes
    await guard.acquireSendSlot(allRecipients);

    return executeWriteNoRetry(async () => {
      let phase: SmtpSubmissionPhase = 'before_rcpt';
      const acceptedRecipients: string[] = [];
      const rejectedRecipients: Array<{ recipient: string; code: number; response: string }> = [];

      try {
        let mailFromCmd = `MAIL FROM:<${envelope.from}>`;
        if (envelope.dsnRet) mailFromCmd += ` RET=${envelope.dsnRet}`;
        if (envelope.dsnEnvid) mailFromCmd += ` ENVID=${envelope.dsnEnvid}`;

        const mailRes = await this.command(mailFromCmd);
        if (mailRes.code < 200 || mailRes.code >= 300) {
          return {
            outcome: 'rejected',
            honestUiLabel: '发送被明确拒绝',
            phase: 'rejected_explicit',
            finalCode: mailRes.code,
            finalResponse: mailRes.raw,
            acceptedRecipients,
            rejectedRecipients,
          };
        }

        for (const rcpt of allRecipients) {
          let rcptCmd = `RCPT TO:<${rcpt}>`;
          if (envelope.dsnNotify) rcptCmd += ` NOTIFY=${envelope.dsnNotify}`;
          const rcptRes = await this.command(rcptCmd);
          if (rcptRes.code >= 200 && rcptRes.code < 300) {
            acceptedRecipients.push(rcpt);
          } else {
            rejectedRecipients.push({
              recipient: rcpt,
              code: rcptRes.code,
              response: rcptRes.raw,
            });
          }
        }

        if (acceptedRecipients.length === 0) {
          return {
            outcome: 'rejected',
            honestUiLabel: '发送被明确拒绝',
            phase: 'rejected_explicit',
            finalCode: rejectedRecipients[0]?.code ?? 550,
            finalResponse: rejectedRecipients[0]?.response ?? 'All recipients rejected',
            acceptedRecipients,
            rejectedRecipients,
          };
        }

        phase = 'rcpt_accepted';

        const dataRes = await this.command('DATA');
        if (dataRes.code !== 354) {
          return {
            outcome: 'rejected',
            honestUiLabel: '发送被明确拒绝',
            phase: 'rejected_explicit',
            finalCode: dataRes.code,
            finalResponse: dataRes.raw,
            acceptedRecipients,
            rejectedRecipients,
          };
        }

        phase = 'data_started';

        // Dot-stuff lines beginning with "." per RFC 5321 §4.5.2
        const normalized = rawMessage.replace(/\r?\n/g, '\r\n');
        const dotStuffed = normalized.replace(/(^|\r\n)\./g, '$1..');
        const payload = dotStuffed.endsWith('\r\n')
          ? `${dotStuffed}.\r\n`
          : `${dotStuffed}\r\n.\r\n`;

        phase = 'data_end_sent';
        await this.writeRaw(payload);

        const finalRes = await this.readResponse();
        if (finalRes.code === 250) {
          return {
            outcome: 'accepted_by_provider',
            honestUiLabel: '邮件服务已受理',
            phase: 'final_250_accepted',
            finalCode: finalRes.code,
            finalResponse: finalRes.raw,
            acceptedRecipients,
            rejectedRecipients,
          };
        }

        // Explicit 4xx/5xx after DATA end
        return {
          outcome: 'rejected',
          honestUiLabel: '发送被明确拒绝',
          phase: 'rejected_explicit',
          finalCode: finalRes.code,
          finalResponse: finalRes.raw,
          acceptedRecipients,
          rejectedRecipients,
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        // If connection broke or timed out after RCPT/DATA started, outcome is strictly in_flight_unknown!
        if (
          phase === 'rcpt_accepted' ||
          phase === 'data_started' ||
          phase === 'data_end_sent'
        ) {
          return {
            outcome: 'in_flight_unknown',
            honestUiLabel: '正在核对，请勿重发',
            phase: 'connection_lost_after_data',
            finalCode: null,
            finalResponse: null,
            acceptedRecipients,
            rejectedRecipients,
            errorMessage: message,
          };
        }

        return {
          outcome: 'rejected',
          honestUiLabel: '发送被明确拒绝',
          phase: 'rejected_explicit',
          finalCode: null,
          finalResponse: null,
          acceptedRecipients,
          rejectedRecipients,
          errorMessage: message,
        };
      }
    });
  }

  async quit(): Promise<void> {
    if (this.isClosed) return;
    try {
      await this.command('QUIT');
    } catch {
      // Ignore errors during QUIT
    } finally {
      this.destroy();
    }
  }

  destroy(): void {
    this.closed = true;
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}
