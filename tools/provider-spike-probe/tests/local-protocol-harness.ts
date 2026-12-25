import http from 'node:http';
import net from 'node:net';

export interface StoredHarnessMessage {
  uid: number;
  raw: string;
  headers: string;
  subject: string;
}

export interface HarnessMailboxFolder {
  rawName: string;
  specialUseTag: string | null;
  uidValidity: string;
  highestModseq: number;
  messages: StoredHarnessMessage[];
}

export interface LocalProtocolHarnessOptions {
  requireImapIdBeforeExamine?: boolean;
  supportCondstore?: boolean;
  supportQresync?: boolean;
  supportIdle?: boolean;
  maxImapConcurrency?: number;
  smtpSupportUtf8?: boolean;
  smtpSupportDsn?: boolean;
  smtpAutoArchiveToSent?: boolean;
  smtpRewriteMessageId?: boolean;
  smtpDropConnectionAfterDataEnd?: boolean;
  smtpPartialRejectRecipient?: string;
  authHeaderMode?: 'strip_forged_and_prepend_trusted' | 'keep_forged_below_trusted' | 'no_trusted';
  trustedAuthservId?: string;
  dsnNonexistentAddr?: string;
  caldavLeakTitle?: string | null;
  caldavSupportFreeBusy?: boolean;
  disconnectIdleOnRevoke?: boolean;
}

/**
 * Lightweight in-process TCP/HTTP protocol harness (IMAP + SMTP + CalDAV)
 * for deterministic, zero-external-dependency Vitest verification of M1–M6 & red-team cases.
 */
export class LocalProtocolHarness {
  private imapServer: net.Server | null = null;
  private smtpServer: net.Server | null = null;
  private caldavServer: http.Server | null = null;

  imapPort = 0;
  smtpPort = 0;
  caldavPort = 0;

  readonly accounts = new Map<string, { password: string; revoked: boolean }>();
  readonly foldersByAccount = new Map<string, Map<string, HarnessMailboxFolder>>();
  readonly activeIdleSockets = new Map<string, Set<net.Socket>>();
  readonly activeImapCounts = new Map<string, number>();
  smtpDataReceivedCount = 0;

  constructor(public readonly config: LocalProtocolHarnessOptions = {}) {}

  addAccount(email: string, password: string): void {
    const key = email.toLowerCase();
    this.accounts.set(key, { password, revoked: false });
    const folders = new Map<string, HarnessMailboxFolder>();
    folders.set('INBOX', {
      rawName: 'INBOX',
      specialUseTag: null,
      uidValidity: '1001',
      highestModseq: 10,
      messages: [],
    });
    folders.set('Sent', {
      rawName: 'Sent',
      specialUseTag: '\\Sent',
      uidValidity: '1002',
      highestModseq: 20,
      messages: [],
    });
    folders.set('Drafts', {
      rawName: 'Drafts',
      specialUseTag: '\\Drafts',
      uidValidity: '1003',
      highestModseq: 30,
      messages: [],
    });
    folders.set('Junk', {
      rawName: 'Junk',
      specialUseTag: '\\Junk',
      uidValidity: '1004',
      highestModseq: 40,
      messages: [],
    });
    folders.set('Trash', {
      rawName: 'Trash',
      specialUseTag: '\\Trash',
      uidValidity: '1005',
      highestModseq: 50,
      messages: [],
    });
    this.foldersByAccount.set(key, folders);
    this.activeIdleSockets.set(key, new Set());
    this.activeImapCounts.set(key, 0);
  }

  injectMessage(accountEmail: string, folderName: string, raw: string): number {
    const folders = this.foldersByAccount.get(accountEmail.toLowerCase());
    const folder = folders?.get(folderName);
    if (!folder) throw new Error(`Missing folder ${folderName} for ${accountEmail}`);
    const splitIdx = raw.search(/\r?\n\r?\n/);
    const headers = splitIdx === -1 ? raw : raw.slice(0, splitIdx);
    const subjMatch = headers.match(/^Subject:\s*(.+)$/im);
    const subject = subjMatch?.[1]?.trim() ?? '';
    const uid = folder.messages.length + 1;
    folder.highestModseq += 1;
    folder.messages.push({ uid, raw, headers, subject });

    // Notify any IDLE clients on INBOX
    if (folderName === 'INBOX') {
      const sockets = this.activeIdleSockets.get(accountEmail.toLowerCase());
      if (sockets) {
        for (const sock of sockets) {
          if (!sock.destroyed) {
            sock.write(`* ${folder.messages.length} EXISTS\r\n`);
          }
        }
      }
    }
    return uid;
  }

  revokeAccount(email: string): void {
    const key = email.toLowerCase();
    const acc = this.accounts.get(key);
    if (acc) {
      acc.revoked = true;
    }
    if (this.config.disconnectIdleOnRevoke !== false) {
      const sockets = this.activeIdleSockets.get(key);
      if (sockets) {
        for (const sock of sockets) {
          if (!sock.destroyed) {
            sock.write('* BYE Credential revoked by administrator\r\n');
            sock.end();
          }
        }
        sockets.clear();
      }
    }
  }

  async start(): Promise<void> {
    this.imapServer = net.createServer((socket) => this.handleImapConnection(socket));
    await new Promise<void>((resolve) => this.imapServer!.listen(0, '127.0.0.1', resolve));
    this.imapPort = (this.imapServer.address() as net.AddressInfo).port;

    this.smtpServer = net.createServer((socket) => this.handleSmtpConnection(socket));
    await new Promise<void>((resolve) => this.smtpServer!.listen(0, '127.0.0.1', resolve));
    this.smtpPort = (this.smtpServer.address() as net.AddressInfo).port;

    this.caldavServer = http.createServer((req, res) => this.handleCalDavRequest(req, res));
    await new Promise<void>((resolve) => this.caldavServer!.listen(0, '127.0.0.1', resolve));
    this.caldavPort = (this.caldavServer.address() as net.AddressInfo).port;
  }

  async stop(): Promise<void> {
    for (const set of this.activeIdleSockets.values()) {
      for (const sock of set) sock.destroy();
      set.clear();
    }
    await Promise.all([
      this.imapServer
        ? new Promise<void>((resolve) => this.imapServer!.close(() => resolve()))
        : Promise.resolve(),
      this.smtpServer
        ? new Promise<void>((resolve) => this.smtpServer!.close(() => resolve()))
        : Promise.resolve(),
      this.caldavServer
        ? new Promise<void>((resolve) => this.caldavServer!.close(() => resolve()))
        : Promise.resolve(),
    ]);
  }

  private getCapabilities(): string {
    const caps = ['IMAP4rev1', 'ID', 'SPECIAL-USE', 'ENABLE'];
    if (this.config.supportIdle !== false) caps.push('IDLE');
    if (this.config.supportCondstore !== false) caps.push('CONDSTORE');
    if (this.config.supportQresync !== false) caps.push('QRESYNC');
    return caps.join(' ');
  }

  private handleImapConnection(socket: net.Socket): void {
    let buffer = '';
    let authedUser: string | null = null;
    let idSent = false;
    let currentFolder: HarnessMailboxFolder | null = null;
    let idleTag: string | null = null;

    socket.write(`* OK [CAPABILITY ${this.getCapabilities()}] TorchLink Local Harness IMAP Ready\r\n`);

    socket.on('close', () => {
      if (authedUser) {
        const cur = this.activeImapCounts.get(authedUser) ?? 1;
        this.activeImapCounts.set(authedUser, Math.max(0, cur - 1));
        this.activeIdleSockets.get(authedUser)?.delete(socket);
      }
    });

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      while (true) {
        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);

        if (idleTag !== null) {
          if (line.trim().toUpperCase() === 'DONE') {
            if (authedUser) {
              this.activeIdleSockets.get(authedUser)?.delete(socket);
            }
            if (!socket.destroyed && socket.writable) {
              socket.write(`${idleTag} OK IDLE terminated\r\n`);
            }
            idleTag = null;
          }
          continue;
        }

        const spaceIdx = line.indexOf(' ');
        if (spaceIdx === -1) continue;
        const tag = line.slice(0, spaceIdx);
        const rest = line.slice(spaceIdx + 1).trim();
        const cmdUpper = rest.split(/\s+/)[0]?.toUpperCase() ?? '';

        if (cmdUpper === 'CAPABILITY') {
          socket.write(`* CAPABILITY ${this.getCapabilities()}\r\n`);
          socket.write(`${tag} OK CAPABILITY completed\r\n`);
        } else if (cmdUpper === 'LOGIN') {
          const match = rest.match(/^LOGIN\s+"([^"]+)"\s+"([^"]+)"$/i);
          const user = match?.[1]?.toLowerCase() ?? '';
          const pass = match?.[2] ?? '';
          const acc = this.accounts.get(user);
          const curCount = this.activeImapCounts.get(user) ?? 0;
          const maxConc = this.config.maxImapConcurrency ?? 5;
          if (!acc || acc.revoked || acc.password !== pass) {
            socket.write(`${tag} NO [AUTHENTICATIONFAILED] Invalid or revoked credentials\r\n`);
          } else if (curCount >= maxConc) {
            socket.write(`${tag} NO [LIMIT] Too many concurrent connections\r\n`);
          } else {
            authedUser = user;
            this.activeImapCounts.set(user, curCount + 1);
            socket.write(`${tag} OK [CAPABILITY ${this.getCapabilities()}] LOGIN completed\r\n`);
          }
        } else if (cmdUpper === 'ID') {
          idSent = true;
          socket.write('* ID ("name" "TorchLink-Local-Harness")\r\n');
          socket.write(`${tag} OK ID completed\r\n`);
        } else if (cmdUpper === 'LIST') {
          if (!authedUser) {
            socket.write(`${tag} NO Not authenticated\r\n`);
            continue;
          }
          const folders = this.foldersByAccount.get(authedUser);
          if (folders) {
            for (const f of folders.values()) {
              const attr = f.specialUseTag ? f.specialUseTag : '';
              socket.write(`* LIST (${attr}) "/" "${f.rawName}"\r\n`);
            }
          }
          socket.write(`${tag} OK LIST completed\r\n`);
        } else if (cmdUpper === 'EXAMINE') {
          if (!authedUser) {
            socket.write(`${tag} NO Not authenticated\r\n`);
            continue;
          }
          if (this.config.requireImapIdBeforeExamine && !idSent) {
            socket.write(`${tag} NO Unsafe Login. Please send RFC 2971 ID first\r\n`);
            continue;
          }
          const match = rest.match(/^EXAMINE\s+"([^"]+)"$/i);
          const name = match?.[1] ?? 'INBOX';
          const folder = this.foldersByAccount.get(authedUser)?.get(name);
          if (!folder) {
            socket.write(`${tag} NO Mailbox not found\r\n`);
            continue;
          }
          currentFolder = folder;
          socket.write(`* ${folder.messages.length} EXISTS\r\n`);
          socket.write(`* OK [UIDVALIDITY ${folder.uidValidity}] UIDs valid\r\n`);
          socket.write(`* OK [UIDNEXT ${folder.messages.length + 1}] Predicted next UID\r\n`);
          if (this.config.supportCondstore !== false) {
            socket.write(`* OK [HIGHESTMODSEQ ${folder.highestModseq}] Highest\r\n`);
          }
          socket.write(`${tag} OK [READ-ONLY] EXAMINE completed\r\n`);
        } else if (cmdUpper === 'ENABLE') {
          const requested = rest.slice('ENABLE'.length).trim().toUpperCase().split(/\s+/);
          const enabled: string[] = [];
          if (requested.includes('CONDSTORE') && this.config.supportCondstore !== false) {
            enabled.push('CONDSTORE');
          }
          if (requested.includes('QRESYNC') && this.config.supportQresync !== false) {
            enabled.push('QRESYNC');
          }
          if (enabled.length > 0) {
            socket.write(`* ENABLED ${enabled.join(' ')}\r\n`);
            socket.write(`${tag} OK ENABLE completed\r\n`);
          } else {
            socket.write(`${tag} NO Extension unsupported\r\n`);
          }
        } else if (cmdUpper === 'IDLE') {
          if (this.config.supportIdle === false) {
            socket.write(`${tag} BAD IDLE not supported\r\n`);
          } else {
            idleTag = tag;
            if (authedUser) {
              this.activeIdleSockets.get(authedUser)?.add(socket);
            }
            socket.write('+ idling\r\n');
          }
        } else if (cmdUpper === 'UID') {
          if (!currentFolder) {
            socket.write(`${tag} NO No mailbox selected\r\n`);
            continue;
          }
          const searchMatch = rest.match(/^UID\s+SEARCH\s+SUBJECT\s+"([^"]+)"$/i);
          if (searchMatch?.[1]) {
            const needle = searchMatch[1];
            const matchingUids = currentFolder.messages
              .filter((m) => m.subject.includes(needle))
              .map((m) => m.uid);
            socket.write(`* SEARCH${matchingUids.length ? ' ' + matchingUids.join(' ') : ''}\r\n`);
            socket.write(`${tag} OK UID SEARCH completed\r\n`);
            continue;
          }
          const fetchMatch = rest.match(/^UID\s+FETCH\s+(\d+)\s+\(BODY\.PEEK\[(HEADER|)\]\)$/i);
          if (fetchMatch?.[1]) {
            const uid = Number.parseInt(fetchMatch[1], 10);
            const isHeader = fetchMatch[2]?.toUpperCase() === 'HEADER';
            const msg = currentFolder.messages.find((m) => m.uid === uid);
            if (!msg) {
              socket.write(`${tag} NO Message not found\r\n`);
              continue;
            }
            const payload = isHeader ? msg.headers + '\r\n\r\n' : msg.raw;
            const byteLen = Buffer.byteLength(payload, 'utf8');
            socket.write(
              `* ${uid} FETCH (UID ${uid} BODY[${isHeader ? 'HEADER' : ''}] {${byteLen}}\r\n${payload})\r\n`,
            );
            socket.write(`${tag} OK UID FETCH completed\r\n`);
            continue;
          }
          socket.write(`${tag} BAD Unsupported UID command\r\n`);
        } else if (cmdUpper === 'NOOP') {
          socket.write(`${tag} OK NOOP completed\r\n`);
        } else if (cmdUpper === 'LOGOUT') {
          socket.write('* BYE Logging out\r\n');
          socket.write(`${tag} OK LOGOUT completed\r\n`);
          socket.end();
        } else {
          socket.write(`${tag} BAD Unknown command\r\n`);
        }
      }
    });
  }

  private handleSmtpConnection(socket: net.Socket): void {
    let buffer = '';
    let inData = false;
    let dataBuffer = '';
    let mailFrom = '';
    let rcptTos: string[] = [];
    let authedUser: string | null = null;

    socket.write('220 torchlink-harness.local ESMTP Ready\r\n');

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      while (true) {
        if (inData) {
          const endIdx = buffer.indexOf('\r\n.\r\n');
          if (endIdx === -1) break;
          dataBuffer += buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          inData = false;
          this.smtpDataReceivedCount += 1;

          // Simulate connection drop after DATA end (Red-Team Case 4!)
          if (this.config.smtpDropConnectionAfterDataEnd) {
            socket.destroy();
            return;
          }

          let storedRaw = dataBuffer.replace(/\r\n\.\./g, '\r\n.');
          if (this.config.smtpRewriteMessageId) {
            storedRaw = storedRaw.replace(
              /^Message-ID:.*$/im,
              `Message-ID: <rewritten-${Date.now()}@harness.local>`,
            );
          }

          // Archive into sender's Sent folder if enabled
          if (this.config.smtpAutoArchiveToSent !== false && authedUser) {
            this.injectMessage(authedUser, 'Sent', storedRaw);
          }

          // Deliver to each accepted recipient (applying auth header transformation)
          const senderDomain = mailFrom.split('@')[1]?.toLowerCase() ?? 'test.example';
          const trustedId = this.config.trustedAuthservId ?? 'mx.harness.local';
          for (const rcpt of rcptTos) {
            const lowerRcpt = rcpt.toLowerCase();
            if (
              this.config.dsnNonexistentAddr &&
              lowerRcpt === this.config.dsnNonexistentAddr.toLowerCase()
            ) {
              // Generate RFC 3464 bounce in sender's INBOX
              if (authedUser) {
                const subjMatch = storedRaw.match(/^Subject:\s*(.+)$/im);
                const bounceRaw = [
                  `From: MAILER-DAEMON@harness.local`,
                  `To: <${authedUser}>`,
                  `Subject: Delivery Status Notification (Failure) ${subjMatch?.[1] ?? ''}`,
                  `MIME-Version: 1.0`,
                  `Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-b"`,
                  ``,
                  `--dsn-b`,
                  `Content-Type: message/delivery-status`,
                  ``,
                  `Reporting-MTA: dns; mx.harness.local`,
                  ``,
                  `Final-Recipient: rfc822; ${lowerRcpt}`,
                  `Action: failed`,
                  `Status: 5.1.1`,
                  `Diagnostic-Code: smtp; 550 5.1.1 User unknown`,
                  `--dsn-b--`,
                ].join('\r\n');
                this.injectMessage(authedUser, 'INBOX', bounceRaw);
              }
              continue;
            }

            if (this.foldersByAccount.has(lowerRcpt)) {
              let deliveredRaw = storedRaw;
              const mode = this.config.authHeaderMode ?? 'strip_forged_and_prepend_trusted';
              const trustedHeader = `Authentication-Results: ${trustedId}; spf=pass smtp.mailfrom=${senderDomain}; dkim=pass header.d=${senderDomain}; dmarc=pass header.from=${senderDomain}`;
              if (mode === 'strip_forged_and_prepend_trusted') {
                deliveredRaw = deliveredRaw.replace(
                  /^Authentication-Results:[^\r\n]*\r\n/gim,
                  '',
                );
                deliveredRaw = `${trustedHeader}\r\n${deliveredRaw}`;
              } else if (mode === 'keep_forged_below_trusted') {
                deliveredRaw = `${trustedHeader}\r\n${deliveredRaw}`;
              }
              this.injectMessage(lowerRcpt, 'INBOX', deliveredRaw);
            }
          }

          dataBuffer = '';
          rcptTos = [];
          socket.write('250 2.0.0 Ok: queued\r\n');
          continue;
        }

        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const upper = line.toUpperCase();

        if (upper.startsWith('EHLO')) {
          const exts = ['250-torchlink-harness.local', '250-SIZE 52428800', '250-8BITMIME', '250-AUTH PLAIN'];
          if (this.config.smtpSupportUtf8 !== false) exts.push('250-SMTPUTF8');
          if (this.config.smtpSupportDsn !== false) exts.push('250-DSN');
          exts.push('250 HELP');
          socket.write(exts.join('\r\n') + '\r\n');
        } else if (upper.startsWith('AUTH PLAIN ')) {
          const token = line.slice('AUTH PLAIN '.length).trim();
          const decoded = Buffer.from(token, 'base64').toString('utf8');
          const parts = decoded.split('\u0000');
          const user = (parts[1] ?? '').toLowerCase();
          const pass = parts[2] ?? '';
          const acc = this.accounts.get(user);
          if (acc && !acc.revoked && acc.password === pass) {
            authedUser = user;
            socket.write('235 2.7.0 Authentication successful\r\n');
          } else {
            socket.write('535 5.7.8 Authentication credentials invalid\r\n');
          }
        } else if (upper.startsWith('MAIL FROM:')) {
          const m = line.match(/<([^>]+)>/);
          mailFrom = m?.[1] ?? '';
          rcptTos = [];
          socket.write('250 2.1.0 Ok\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          const m = line.match(/<([^>]+)>/);
          const rcpt = m?.[1] ?? '';
          if (
            this.config.smtpPartialRejectRecipient &&
            rcpt.toLowerCase() === this.config.smtpPartialRejectRecipient.toLowerCase()
          ) {
            socket.write('550 5.1.1 Recipient address rejected\r\n');
          } else {
            rcptTos.push(rcpt);
            socket.write('250 2.1.5 Ok\r\n');
          }
        } else if (upper === 'DATA') {
          inData = true;
          dataBuffer = '';
          socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 2.0.0 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 Ok\r\n');
        }
      }
    });
  }

  private handleCalDavRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    const authHeader = req.headers.authorization ?? '';
    if (authHeader.startsWith('Basic ')) {
      const decoded = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
      const colonIdx = decoded.indexOf(':');
      const user = decoded.slice(0, colonIdx).toLowerCase();
      const pass = decoded.slice(colonIdx + 1);
      const acc = this.accounts.get(user);
      if (!acc || acc.revoked || acc.password !== pass) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="CalDAV"' });
        res.end('Unauthorized');
        return;
      }
    }

    const method = (req.method ?? 'GET').toUpperCase();
    if (method === 'OPTIONS') {
      res.writeHead(200, {
        DAV: '1, 2, calendar-access, calendar-schedule',
        Allow: 'OPTIONS, PROPFIND, REPORT',
      });
      res.end();
      return;
    }

    if (method === 'PROPFIND') {
      res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(
        '<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/</D:href></D:response></D:multistatus>',
      );
      return;
    }

    if (method === 'REPORT') {
      if (this.config.caldavSupportFreeBusy === false) {
        res.writeHead(501, { 'Content-Type': 'text/plain' });
        res.end('Not Implemented');
        return;
      }
      const leakLine = this.config.caldavLeakTitle
        ? `SUMMARY:${this.config.caldavLeakTitle}\r\n`
        : '';
      const body = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'PRODID:-//TorchLink//LocalHarness//EN',
        'BEGIN:VFREEBUSY',
        'DTSTART:20261217T000000Z',
        'DTEND:20261224T000000Z',
        'FREEBUSY;FBTYPE=BUSY:20261218T020000Z/20261218T030000Z',
        ...(leakLine ? [leakLine.trim()] : []),
        'END:VFREEBUSY',
        'END:VCALENDAR',
      ].join('\r\n');
      res.writeHead(200, { 'Content-Type': 'text/calendar; charset=utf-8' });
      res.end(body);
      return;
    }

    res.writeHead(405);
    res.end('Method Not Allowed');
  }
}
