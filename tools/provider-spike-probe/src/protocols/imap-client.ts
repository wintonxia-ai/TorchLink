import net from 'node:net';
import tls from 'node:tls';

export interface ImapConnectionOptions {
  host: string;
  port: number;
  tls: boolean;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  rejectUnauthorized?: boolean;
}

export interface ImapCommandResult {
  tag: string;
  status: 'OK' | 'NO' | 'BAD';
  statusLine: string;
  untaggedLines: string[];
  literals: string[];
  literalsRaw: Buffer[];
}

export interface ImapFolderListEntry {
  attributes: string[];
  delimiter: string;
  name: string;
}

export interface ImapExamineResult {
  mailbox: string;
  exists: number;
  uidValidity: string | null;
  uidNext: number | null;
  highestModseq: string | null;
  readOnly: boolean;
}

export interface ImapIdleEvent {
  type: 'exists' | 'bye' | 'closed' | 'timeout' | 'other';
  rawLine?: string;
  atMs: number;
}

export interface ImapIdleSession {
  tag: string;
  awaitEvent: (timeoutMs: number) => Promise<ImapIdleEvent>;
  stop: () => Promise<void>;
}

type ImapToken =
  | { kind: 'line'; text: string }
  | { kind: 'literal'; bytes: Buffer };

/**
 * Lightweight RFC 3501/9051/7162/6154/2971/2177 IMAP client built on Node net/tls.
 * Uses a byte-level Buffer literal state machine so multi-chunk TCP/TLS fragmentation
 * and non-UTF-8 (GBK/GB18030) raw bytes in {N} literals NEVER deadlock or drift byte counts.
 */
export class MinimalImapClient {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private expectedLiteralBytes = 0;
  private tagCounter = 0;
  private closed = false;
  private pendingTokenResolvers: Array<{
    resolve: (token: ImapToken) => void;
    reject: (err: Error) => void;
  }> = [];
  private queuedTokens: ImapToken[] = [];
  private idleListener: ((line: string) => void) | null = null;
  private closeListeners: Array<() => void> = [];
  private readonly connectTimeoutMs: number;
  private readonly cmdTimeoutMs: number;
  greetingLine = '';

  constructor(private readonly options: ImapConnectionOptions) {
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
    this.cmdTimeoutMs = options.cmdTimeoutMs ?? 15_000;
  }

  get isClosed(): boolean {
    return this.closed || this.socket === null || this.socket.destroyed;
  }

  onClose(listener: () => void): void {
    if (this.isClosed) {
      listener();
      return;
    }
    this.closeListeners.push(listener);
  }

  async connect(): Promise<string> {
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          socket.destroy();
          reject(new Error(`IMAP connect timeout after ${this.connectTimeoutMs}ms`));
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

      socket.on('data', (chunk: Buffer) => this.handleChunk(chunk));
      socket.on('error', (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        } else {
          this.failWaiters(err);
        }
      });
      socket.on('close', () => {
        this.closed = true;
        this.failWaiters(new Error('IMAP socket closed by peer'));
        for (const fn of this.closeListeners) fn();
        this.closeListeners = [];
      });
    });

    const greetingToken = await this.readToken(this.cmdTimeoutMs);
    this.greetingLine = greetingToken.kind === 'line' ? greetingToken.text : '';
    return this.greetingLine;
  }

  private handleChunk(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this.drainBuffer();
  }

  private emitToken(token: ImapToken): void {
    if (token.kind === 'line' && this.idleListener) {
      this.idleListener(token.text);
      return;
    }
    if (this.pendingTokenResolvers.length > 0) {
      const next = this.pendingTokenResolvers.shift()!;
      next.resolve(token);
      return;
    }
    this.queuedTokens.push(token);
  }

  /**
   * Byte-accurate IMAP parser:
   * - In literal mode (expectedLiteralBytes > 0), waits for exact N raw bytes without splitting CRLF
   * - In line mode, extracts CRLF-terminated lines and detects {N} literal headers immediately
   */
  private drainBuffer(): void {
    while (true) {
      if (this.expectedLiteralBytes > 0) {
        if (this.buffer.length < this.expectedLiteralBytes) {
          break;
        }
        const rawBytes = Buffer.from(this.buffer.subarray(0, this.expectedLiteralBytes));
        this.buffer = this.buffer.subarray(this.expectedLiteralBytes);
        this.expectedLiteralBytes = 0;
        this.emitToken({ kind: 'literal', bytes: rawBytes });
        continue;
      }

      const idx = this.buffer.indexOf('\r\n');
      if (idx === -1) break;

      const line = this.buffer.subarray(0, idx).toString('utf8');
      this.buffer = this.buffer.subarray(idx + 2);

      // Detect untagged literal size suffix {N} BEFORE reading any further lines
      if (line.startsWith('* ')) {
        const literalMatch = line.match(/\{(\d+)\}$/);
        if (literalMatch?.[1]) {
          const byteCount = Number.parseInt(literalMatch[1], 10);
          if (byteCount > 0) {
            this.expectedLiteralBytes = byteCount;
          }
        }
      }

      this.emitToken({ kind: 'line', text: line });
    }
  }

  private failWaiters(err: Error): void {
    while (this.pendingTokenResolvers.length > 0) {
      const next = this.pendingTokenResolvers.shift()!;
      next.reject(err);
    }
  }

  private readToken(timeoutMs: number): Promise<ImapToken> {
    if (this.queuedTokens.length > 0) {
      return Promise.resolve(this.queuedTokens.shift()!);
    }
    if (this.isClosed) {
      return Promise.reject(new Error('IMAP connection is closed'));
    }
    return new Promise<ImapToken>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.pendingTokenResolvers.indexOf(entry);
        if (idx !== -1) this.pendingTokenResolvers.splice(idx, 1);
        reject(new Error(`IMAP read timeout after ${timeoutMs}ms`));
      }, timeoutMs);

      const entry = {
        resolve: (token: ImapToken) => {
          clearTimeout(timer);
          resolve(token);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      this.pendingTokenResolvers.push(entry);
    });
  }

  private async readLine(timeoutMs: number): Promise<string> {
    while (true) {
      const token = await this.readToken(timeoutMs);
      if (token.kind === 'line') return token.text;
    }
  }

  private writeRaw(data: string): Promise<void> {
    if (!this.socket || this.isClosed) {
      return Promise.reject(new Error('IMAP socket not connected'));
    }
    return new Promise((resolve, reject) => {
      this.socket!.write(data, 'utf8', (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  async command(cmd: string, timeoutMs = this.cmdTimeoutMs): Promise<ImapCommandResult> {
    this.tagCounter += 1;
    const tag = `A${String(this.tagCounter).padStart(4, '0')}`;
    await this.writeRaw(`${tag} ${cmd}\r\n`);

    const untaggedLines: string[] = [];
    const literals: string[] = [];
    const literalsRaw: Buffer[] = [];

    while (true) {
      const token = await this.readToken(timeoutMs);
      if (token.kind === 'literal') {
        literalsRaw.push(token.bytes);
        literals.push(token.bytes.toString('utf8'));
        continue;
      }

      const line = token.text;
      if (line.startsWith(`${tag} `)) {
        const rest = line.slice(tag.length + 1);
        const spaceIdx = rest.indexOf(' ');
        const statusWord = (spaceIdx === -1 ? rest : rest.slice(0, spaceIdx)).toUpperCase();
        const status: 'OK' | 'NO' | 'BAD' =
          statusWord === 'OK' ? 'OK' : statusWord === 'NO' ? 'NO' : 'BAD';
        return {
          tag,
          status,
          statusLine: line,
          untaggedLines,
          literals,
          literalsRaw,
        };
      }

      untaggedLines.push(line);
    }
  }

  async capability(): Promise<string[]> {
    const res = await this.command('CAPABILITY');
    const caps = new Set<string>();
    for (const line of [...res.untaggedLines, res.statusLine, this.greetingLine]) {
      const match = line.match(/CAPABILITY\s+([^\]]+)/i);
      if (match?.[1]) {
        for (const token of match[1].trim().split(/\s+/)) {
          if (token) caps.add(token.toUpperCase());
        }
      }
    }
    return Array.from(caps);
  }

  async login(username: string, password: string): Promise<ImapCommandResult> {
    const safeUser = username.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const safePass = password.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return this.command(`LOGIN "${safeUser}" "${safePass}"`);
  }

  async sendId(params: Record<string, string>): Promise<ImapCommandResult> {
    const pairs = Object.entries(params)
      .map(([k, v]) => `"${k}" "${v}"`)
      .join(' ');
    return this.command(`ID (${pairs})`);
  }

  async list(reference = '""', pattern = '"*"'): Promise<ImapFolderListEntry[]> {
    const res = await this.command(`LIST ${reference} ${pattern}`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP LIST failed: ${res.statusLine}`);
    }
    const folders: ImapFolderListEntry[] = [];
    for (const line of res.untaggedLines) {
      const match = line.match(/^\*\s+LIST\s+\(([^)]*)\)\s+(?:"([^"]*)"|NIL)\s+(?:"([^"]+)"|(\S+))$/i);
      if (match) {
        const attrs = (match[1] ?? '')
          .trim()
          .split(/\s+/)
          .filter(Boolean);
        const delimiter = match[2] ?? '/';
        const name = match[3] ?? match[4] ?? '';
        folders.push({ attributes: attrs, delimiter, name });
      }
    }
    return folders;
  }

  /**
   * Read-only EXAMINE (never SELECT) to guarantee zero side-effects on mailbox flags.
   */
  async examine(mailbox: string): Promise<ImapExamineResult> {
    const safeName = mailbox.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const res = await this.command(`EXAMINE "${safeName}"`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP EXAMINE "${mailbox}" failed: ${res.statusLine}`);
    }

    let exists = 0;
    let uidValidity: string | null = null;
    let uidNext: number | null = null;
    let highestModseq: string | null = null;

    for (const line of [...res.untaggedLines, res.statusLine]) {
      const existsMatch = line.match(/^\*\s+(\d+)\s+EXISTS\b/i);
      if (existsMatch?.[1]) exists = Number.parseInt(existsMatch[1], 10);

      const uvMatch = line.match(/\[UIDVALIDITY\s+(\d+)\]/i);
      if (uvMatch?.[1]) uidValidity = uvMatch[1];

      const unMatch = line.match(/\[UIDNEXT\s+(\d+)\]/i);
      if (unMatch?.[1]) uidNext = Number.parseInt(unMatch[1], 10);

      const msMatch = line.match(/\[HIGHESTMODSEQ\s+(\d+)\]/i);
      if (msMatch?.[1]) highestModseq = msMatch[1];
    }

    return {
      mailbox,
      exists,
      uidValidity,
      uidNext,
      highestModseq,
      readOnly: true,
    };
  }

  async enable(extensions: string[]): Promise<ImapCommandResult> {
    return this.command(`ENABLE ${extensions.join(' ')}`);
  }

  async noop(): Promise<ImapCommandResult> {
    return this.command('NOOP');
  }

  async uidSearchSubject(subjectToken: string): Promise<number[]> {
    const safe = subjectToken.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const res = await this.command(`UID SEARCH SUBJECT "${safe}"`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP UID SEARCH failed: ${res.statusLine}`);
    }
    const uids: number[] = [];
    for (const line of res.untaggedLines) {
      const match = line.match(/^\*\s+SEARCH(?:\s+(.*))?$/i);
      if (match?.[1]) {
        for (const token of match[1].trim().split(/\s+/)) {
          const n = Number.parseInt(token, 10);
          if (Number.isInteger(n) && n > 0) uids.push(n);
        }
      }
    }
    return uids;
  }

  async uidFetchPeekHeader(uid: number): Promise<string> {
    const res = await this.command(`UID FETCH ${uid} (BODY.PEEK[HEADER])`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP UID FETCH HEADER failed: ${res.statusLine}`);
    }
    return res.literals[0] ?? '';
  }

  async uidFetchPeekRaw(uid: number): Promise<string> {
    const res = await this.command(`UID FETCH ${uid} (BODY.PEEK[])`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP UID FETCH BODY.PEEK[] failed: ${res.statusLine}`);
    }
    return res.literals[0] ?? '';
  }

  async uidFetchPeekRawBytes(uid: number): Promise<Buffer> {
    const res = await this.command(`UID FETCH ${uid} (BODY.PEEK[])`);
    if (res.status !== 'OK') {
      throw new Error(`IMAP UID FETCH BODY.PEEK[] failed: ${res.statusLine}`);
    }
    return res.literalsRaw[0] ?? Buffer.alloc(0);
  }

  /**
   * Two-phase RFC 2177 IDLE session:
   * - `enterIdle()` sends IDLE and starts buffering untagged EXISTS/BYE/close events immediately.
   * - `awaitEvent(timeoutMs)` starts the timeout countdown ONLY when called (e.g. after T1!).
   * - `stop()` sends DONE and cleanly consumes the tagged OK IDLE termination response.
   */
  async enterIdle(): Promise<ImapIdleSession> {
    this.tagCounter += 1;
    const tag = `A${String(this.tagCounter).padStart(4, '0')}`;
    await this.writeRaw(`${tag} IDLE\r\n`);

    const contLine = await this.readLine(this.cmdTimeoutMs);
    let earlyEvent: ImapIdleEvent | null = null;
    let activeResolver: ((ev: ImapIdleEvent) => void) | null = null;
    let doneSent = false;
    let taggedCompleted = false;

    const recordEvent = (ev: ImapIdleEvent) => {
      if (activeResolver) {
        const resolve = activeResolver;
        activeResolver = null;
        resolve(ev);
      } else if (!earlyEvent) {
        earlyEvent = ev;
      }
    };

    if (!contLine.startsWith('+')) {
      earlyEvent = { type: 'other', rawLine: contLine, atMs: Date.now() };
      taggedCompleted = true;
    } else {
      this.onClose(() => {
        taggedCompleted = true;
        recordEvent({ type: 'closed', atMs: Date.now() });
      });

      this.idleListener = (line: string) => {
        if (/^\*\s+\d+\s+EXISTS\b/i.test(line)) {
          recordEvent({ type: 'exists', rawLine: line, atMs: Date.now() });
        } else if (/^\*\s+BYE\b/i.test(line)) {
          taggedCompleted = true;
          recordEvent({ type: 'bye', rawLine: line, atMs: Date.now() });
        } else if (line.startsWith(`${tag} `)) {
          taggedCompleted = true;
          recordEvent({ type: 'other', rawLine: line, atMs: Date.now() });
        }
      };

      while (this.queuedTokens.length > 0 && !earlyEvent) {
        const tok = this.queuedTokens.shift()!;
        if (tok.kind === 'line') {
          this.idleListener(tok.text);
        }
      }
    }

    const stop = async () => {
      if (doneSent) return;
      doneSent = true;
      this.idleListener = null;
      if (taggedCompleted || this.isClosed) return;
      try {
        await this.writeRaw('DONE\r\n');
        // Consume the tagged OK IDLE response so the connection stays synchronized
        const deadline = Date.now() + Math.min(this.cmdTimeoutMs, 3000);
        while (!this.isClosed && Date.now() < deadline) {
          const line = await this.readLine(Math.max(100, deadline - Date.now()));
          if (line.startsWith(`${tag} `)) {
            taggedCompleted = true;
            break;
          }
        }
      } catch {
        // Ignore peer close while terminating IDLE
      }
    };

    const awaitEvent = async (timeoutMs: number): Promise<ImapIdleEvent> => {
      if (earlyEvent) {
        const ev = earlyEvent;
        earlyEvent = null;
        if (ev.type === 'exists') {
          await stop();
        }
        return ev;
      }

      const ev = await new Promise<ImapIdleEvent>((resolve) => {
        const timer = setTimeout(() => {
          activeResolver = null;
          resolve({ type: 'timeout', atMs: Date.now() });
        }, timeoutMs);

        activeResolver = (received) => {
          clearTimeout(timer);
          resolve(received);
        };
      });

      if (ev.type === 'exists' || ev.type === 'timeout') {
        await stop();
      }
      return ev;
    };

    return { tag, awaitEvent, stop };
  }

  async waitIdleEvent(timeoutMs: number): Promise<ImapIdleEvent> {
    const session = await this.enterIdle();
    return session.awaitEvent(timeoutMs);
  }

  async logout(): Promise<void> {
    if (this.isClosed) return;
    try {
      await this.command('LOGOUT', 3000);
    } catch {
      // Ignore disconnect errors during logout
    } finally {
      this.destroy();
    }
  }

  destroy(): void {
    this.closed = true;
    this.idleListener = null;
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}
