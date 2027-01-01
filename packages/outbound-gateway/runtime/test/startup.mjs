import assert from "node:assert/strict";
import { Client } from "pg";
import { launch } from "./fixtures.mjs";

async function role(dsn, sql, success) {
  const c = new Client({ connectionString: dsn });
  await c.connect();
  try {
    await c.query("BEGIN READ WRITE");
    await c.query(sql);
    assert(success);
    return "ok";
  } catch (e) {
    assert(!success && e.code === "42501");
    return e.code;
  } finally {
    await c.query("rollback");
    await c.end();
  }
}

export async function bootCases(admin, env, port, upgraded = false) {
  const roles = await admin.query("select rolname,rolcanlogin from pg_roles where rolname=any($1) order by 1", [
    ["tl_ogw_owner", "tl_ogw_reader", "tl_ogw_writer"],
  ]);
  assert.deepEqual(
    roles.rows.map((r) => r.rolcanlogin),
    [false, true, true],
  );
  const tables = await admin.query("select count(*) from pg_tables where schemaname='tl_ogw'");
  assert.equal(tables.rows[0].count, upgraded ? "4" : "3");
  const select = "select * from tl_ogw.outbound_actions limit 0";
  const insert = "insert into tl_ogw.revocations(target_kind,target_value) values('caller_subject','test')";
  const update = "update tl_ogw.outbound_actions set error_code=null where false";
  const del = "delete from tl_ogw.audit_events where false";
  const verify = async (roleName, ok, denied) => {
    const dsn = env[`OGW_${roleName}_DSN`];
    const states = [];
    for (const sql of ok) states.push(await role(dsn, sql, true));
    for (const sql of denied) states.push(await role(dsn, sql, false));
    console.log("acl", roleName, states.join(","));
  };
  console.log("schema tables=" + tables.rows[0].count + " login(owner,reader,writer)=false,true,true");
  await verify("READER", [select], [insert, update, del, "truncate tl_ogw.audit_events"]);
  await verify(
    "WRITER",
    [select, insert, update],
    [
      del,
      "update tl_ogw.audit_events set reason=null where false",
      "update tl_ogw.outbound_actions set recipient='x' where false",
      "delete from tl_ogw.revocations where false",
    ],
  );

  for (const k of Object.keys(env).filter(
    (k) => k.startsWith("OGW_") || k === "BOX_0" || k === "NODE_EXTRA_CA_CERTS",
  )) {
    const cfg = { ...env };
    delete cfg[k];
    await launch(cfg, port, k === "NODE_EXTRA_CA_CERTS" ? "no_CA" : `missing_${k}`, "");
  }
  for (const [label, inject, repair] of [
    [
      "reader_update",
      "grant update(state) on tl_ogw.outbound_actions to tl_ogw_reader",
      "revoke update(state) on tl_ogw.outbound_actions from tl_ogw_reader",
    ],
    ["public_write", "grant insert on tl_ogw.revocations to public", "revoke insert on tl_ogw.revocations from public"],
    [
      "writer_insert",
      "revoke insert on tl_ogw.audit_events from tl_ogw_writer",
      "grant insert on tl_ogw.audit_events to tl_ogw_writer",
    ],
    [
      "writer_column",
      "revoke update(state) on tl_ogw.outbound_actions from tl_ogw_writer",
      "grant update(state) on tl_ogw.outbound_actions to tl_ogw_writer",
    ],
    ["db_denied", "revoke connect on database DB from tl_ogw_reader", "grant connect on database DB to tl_ogw_reader"],
  ]) {
    await admin.query(inject.replace("DB", admin.database));
    try {
      await launch(env, port, label, "");
    } finally {
      await admin.query(repair.replace("DB", admin.database));
    }
  }
  if (upgraded) {
    await verify(
      "READER",
      [],
      [
        "update tl_ogw.v2_bindings set policy_id=null where false",
        "insert into tl_ogw.v2_bindings default values",
        "update tl_ogw.outbound_actions set to_list=null where false",
      ],
    );
    await admin.query("grant update(policy_id) on tl_ogw.v2_bindings to tl_ogw_reader");
    try {
      await launch(env, port, "v2_column", "");
    } finally {
      await admin.query("revoke update(policy_id) on tl_ogw.v2_bindings from tl_ogw_reader");
    }
  }
  await launch(env, port, "sim_pg17", "wrongVersion");
  await launch(env, port, "tls_disconnect", "disconnect");
  await launch(env, port, "sim_blackhole", "blackhole");
}
