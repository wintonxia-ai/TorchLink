import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { MinimalImapClient } from '../src/protocols/imap-client';

describe('[E2-P0-3] MinimalImapClient byte-level literal parsing across fragmented TCP chunks & non-UTF-8 bytes', () => {
  const servers: net.Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop()!;
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it('reads multi-chunk delayed {N} literals containing raw non-UTF-8 (GBK/GB18030) bytes without timeout or byte-offset drift', async () => {
    // Construct a raw RFC 5322 message containing invalid-UTF-8 GBK bytes (e.g. "测试邮件" in GBK: B2 E2 CA D4 D3 CA BC FE)
    const headerBuf = Buffer.from(
      'From: <sender@test.example>\r\nSubject: =?GBK?B?suLK1NPKvP4=?=\r\nContent-Type: text/plain; charset=GBK\r\n\r\n',
      'ascii',
    );
    const gbkBodyBuf = Buffer.from([
      0xb2, 0xe2, 0xca, 0xd4, 0xd3, 0xca, 0xbc, 0xfe, // GBK "测试邮件" (NOT valid UTF-8!)
      0x0d, 0x0a, // Embedded CRLF inside literal!
      0x81, 0xfe, 0x90, 0xa1, 0xff, 0x0d, 0x0a, // More arbitrary non-UTF-8 bytes + CRLF!
    ]);
    const fullRawMessage = Buffer.concat([headerBuf, gbkBodyBuf]);

    const server = net.createServer((socket) => {
      let reqBuf = '';
      socket.write('* OK Fragmented IMAP Stub Ready\r\n');
      socket.on('data', (chunk) => {
        reqBuf += chunk.toString('utf8');
        while (true) {
          const idx = reqBuf.indexOf('\r\n');
          if (idx === -1) break;
          const line = reqBuf.slice(0, idx);
          reqBuf = reqBuf.slice(idx + 2);
          const tag = line.split(' ')[0]!;
          const upper = line.toUpperCase();

          if (upper.includes('UID FETCH')) {
            const responsePrefix = Buffer.from(
              `* 1 FETCH (UID 1 BODY[] {${fullRawMessage.length}}\r\n`,
              'ascii',
            );
            const responseSuffix = Buffer.from(`)\r\n${tag} OK UID FETCH completed\r\n`, 'ascii');
            const fullWire = Buffer.concat([responsePrefix, fullRawMessage, responseSuffix]);

            // Deliberately fragment into tiny 7-byte chunks with 5ms delays between chunks!
            let offset = 0;
            const sendNextChunk = () => {
              if (socket.destroyed || offset >= fullWire.length) return;
              const slice = fullWire.subarray(offset, Math.min(offset + 7, fullWire.length));
              offset += slice.length;
              socket.write(slice);
              if (offset < fullWire.length) {
                setTimeout(sendNextChunk, 5);
              }
            };
            sendNextChunk();
          } else if (upper.includes('NOOP')) {
            socket.write(`${tag} OK NOOP completed\r\n`);
          } else if (upper.includes('LOGOUT')) {
            socket.write(`* BYE Bye\r\n${tag} OK LOGOUT completed\r\n`);
            socket.end();
          } else {
            socket.write(`${tag} OK Completed\r\n`);
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    const port = (server.address() as net.AddressInfo).port;

    const client = new MinimalImapClient({
      host: '127.0.0.1',
      port,
      tls: false,
      cmdTimeoutMs: 3000,
    });
    await client.connect();

    const receivedBytes = await client.uidFetchPeekRawBytes(1);
    expect(receivedBytes.length).toBe(fullRawMessage.length);
    expect(Buffer.compare(receivedBytes, fullRawMessage)).toBe(0);

    // Follow-up command on the SAME socket MUST still be perfectly synchronized (proves zero drift!)
    const noopRes = await client.noop();
    expect(noopRes.status).toBe('OK');

    await client.logout();
  });

  it('consumes tagged OK IDLE completion after DONE so subsequent IMAP commands stay synchronized', async () => {
    const server = net.createServer((socket) => {
      let reqBuf = '';
      let idleTag: string | null = null;
      socket.write('* OK IDLE Stub Ready\r\n');
      socket.on('data', (chunk) => {
        reqBuf += chunk.toString('utf8');
        while (true) {
          const idx = reqBuf.indexOf('\r\n');
          if (idx === -1) break;
          const line = reqBuf.slice(0, idx);
          reqBuf = reqBuf.slice(idx + 2);
          if (idleTag) {
            if (line.trim().toUpperCase() === 'DONE') {
              socket.write(`${idleTag} OK IDLE terminated\r\n`);
              idleTag = null;
            }
            continue;
          }
          const tag = line.split(' ')[0]!;
          if (line.toUpperCase().includes('IDLE')) {
            idleTag = tag;
            socket.write('+ idling\r\n');
            setTimeout(() => {
              if (!socket.destroyed) socket.write('* 2 EXISTS\r\n');
            }, 20);
          } else if (line.toUpperCase().includes('NOOP')) {
            socket.write(`${tag} OK NOOP completed\r\n`);
          } else {
            socket.write(`${tag} OK Done\r\n`);
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    const port = (server.address() as net.AddressInfo).port;

    const client = new MinimalImapClient({ host: '127.0.0.1', port, tls: false });
    await client.connect();

    const idleSession = await client.enterIdle();
    const ev = await idleSession.awaitEvent(1000);
    expect(ev.type).toBe('exists');
    await idleSession.stop();

    // Next command immediately sees its own tagged OK, NOT a leftover IDLE completion line!
    const noopRes = await client.noop();
    expect(noopRes.status).toBe('OK');
    expect(noopRes.statusLine).toContain('NOOP completed');

    await client.logout();
  });
});
