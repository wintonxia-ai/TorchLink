// This subprocess is killed only by its own isolated test parent at a selected transition.
import { Resolver } from 'node:dns/promises';
import { createBffServer } from '../src/server.ts';
import { PgBffStore } from '../src/store/pg-store.ts';

if (!process.send || process.env.NODE_ENV !== 'test') throw Error('isolated runner required');
process.once('message', async ({ connection, receiving, signer, moment, port }) => {
  const db = new URL(connection);
  if (db.hostname !== '127.0.0.1' || db.port !== '55432' || !/^\/wh_test_[0-9a-f]{16}$/.test(db.pathname)) {
    throw Error('isolated temporary database required');
  }
  const configured = new WeakSet();
  for (const method of ['resolve4','resolve6']) {
    const fn = Resolver.prototype[method];
    Resolver.prototype[method] = function (name) {
      if (!configured.has(this)) {
        this.setServers(['127.0.0.1:' + port]);
        configured.add(this);
      }
      return fn.call(this,name);
    };
  }
  const store = new PgBffStore(connection);
  store.pool.on('connect', client => {
    const query = client.query.bind(client);
    let inserted = false;
    client.query = function (text,...args) {
      if (typeof args.at(-1) === 'function') return query(text,...args);
      return query(text,...args).then(row => {
        if (/INSERT INTO mail_messages/.test(text) && row.rowCount === 1) inserted = true;
        if (inserted && text === 'COMMIT' && row.command === 'COMMIT' && moment==='after') {
          process.send('after');
          return new Promise(()=>{});
        }
        if (inserted && moment==='before') {
          process.send('before');
          return new Promise(()=>{});
        }
        return row;
      });
    };
  });
  const { app } = await createBffServer({
    store,
    inboundWebhook:{
      webhookSecret:signer,resendApiBaseUrl:receiving,resendApiKey:'fixture',allowUnsafeLoopbackForTest:true,
    },
  });
  const address = await app.listen({host:'127.0.0.1',port:0});
  process.send({address});
});
