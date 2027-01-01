import { Pool, type PoolClient } from "pg";
import { check } from "./protocol.js";

export function pool(dsn: string, role: "reader" | "writer") {
  const url = new URL(dsn);
  check(["postgresql:", "postgres:"].includes(url.protocol) && !url.search && !url.hash);
  check(url.username === `tl_ogw_${role}` && url.password && url.hostname && url.port && url.pathname.length > 1);
  const db = new Pool({
    connectionString: dsn,
    connectionTimeoutMillis: 900,
    statement_timeout: 1200,
    query_timeout: 1500,
    options: "-c search_path=pg_catalog -c synchronous_commit=on",
  });
  db.on("error", () => console.error("POOL_DISCONNECTED"));
  return db;
}

// PG16 catalog projection of the sealed migration, independent of database OIDs and ACLs.
const shape = `with objects as (
 select c.* from pg_class c where relnamespace='tl_ogw'::regnamespace
), parts as (
 select json_build_array(relname,relkind,relpersistence,pg_get_userbyid(relowner),relrowsecurity,
   case when relkind='i' then pg_get_indexdef(oid) end)::text item from objects
 union all
 select json_build_array(relname,attname,attnum,format_type(atttypid,atttypmod),attnotnull,attidentity,
   attgenerated,attcollation::regcollation::text,pg_get_expr(adbin,adrelid))::text
 from objects o join pg_attribute on attrelid=o.oid left join pg_attrdef on adrelid=o.oid and adnum=attnum
 where attnum>0 and not attisdropped
 union all
 select json_build_array(relname,conname,convalidated,pg_get_constraintdef(k.oid))::text
 from objects o join pg_constraint k on conrelid=o.oid
)
select encode(sha256(convert_to(string_agg(item,E'\\n' order by item collate "C"),'UTF8')),'hex') fingerprint
from parts`;
const expected = "54b609460fbf9a14873e0a28bb8c2a026069397f1080618b8b662186dd0d6e99";

const permissions = `
with roles as (
 select * from pg_roles where rolname in ('tl_ogw_owner','tl_ogw_reader','tl_ogw_writer')
), objects as (
 select * from pg_class where relnamespace='tl_ogw'::regnamespace
), tables as (
 select * from objects where relkind='r'
), cols as (
 select t.oid,relname,attname,attnum from tables t join pg_attribute a on attrelid=t.oid
 where attnum>0 and not attisdropped
)
select session_user=current_user and current_user=$1 and not pg_is_in_recovery()
 and current_setting('transaction_read_only')='on' and current_setting('synchronous_commit')='on'
 and current_setting('server_encoding')='UTF8'
 and (select count(*)=3 and bool_and(not (rolsuper or rolinherit or rolcreaterole or rolcreatedb
   or rolreplication or rolbypassrls) and rolcanlogin=(rolname<>'tl_ogw_owner')) from roles)
 and not exists(select from pg_auth_members where member in (select oid from roles)
   or roleid in (select oid from roles))
 and not exists(select from pg_shdepend where refclassid='pg_authid'::regclass
   and refobjid=current_user::regrole and deptype='o')
 and not exists(select from pg_database d cross join lateral
   aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) acl
   where d.datname=current_database() and acl.grantee=0)
 and not has_schema_privilege('public','USAGE')
 and has_database_privilege(current_database(),'CONNECT')
 and not has_database_privilege(current_database(),'CREATE,TEMP,CONNECT WITH GRANT OPTION')
 and not exists(select from pg_namespace where has_schema_privilege(oid,'CREATE'))
 and (select nspowner='tl_ogw_owner'::regrole and has_schema_privilege(oid,'USAGE')
   and not has_schema_privilege(oid,'USAGE WITH GRANT OPTION') from pg_namespace where nspname='tl_ogw')
 and not exists(select from pg_proc where prosecdef and has_function_privilege(oid,'EXECUTE'))
 and not exists(select from pg_trigger where tgrelid in (select oid from tables) and not tgisinternal)
 and not exists(select from pg_rewrite where ev_class in (select oid from tables))
 and not exists(select from pg_class where case when relkind='S'
   then has_sequence_privilege(oid,'USAGE,SELECT,UPDATE') else false end)
 and (select count(*)=3 and bool_and(has_table_privilege(oid,'SELECT')
   and has_table_privilege(oid,'INSERT')=$2
   and not has_table_privilege(oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,
     INSERT WITH GRANT OPTION,SELECT WITH GRANT OPTION')) from tables)
 and (select bool_and(has_column_privilege(oid,attnum,'SELECT')
   and has_column_privilege(oid,attnum,'INSERT')=$2
   and has_column_privilege(oid,attnum,'UPDATE')=($2 and relname='outbound_actions'
     and attname in ('state','state_version','claimed_at','updated_at','jmap_submission_id','jmap_email_id','error_code'))
   and not has_column_privilege(oid,attnum,'REFERENCES,SELECT WITH GRANT OPTION,
     INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')) from cols)
 as ok, current_database() db, inet_server_addr() host, inet_server_port() port,
 'tl_ogw'::regnamespace::oid schema_id`;

export async function probe(db: Pool, writer: boolean) {
  const c = await db.connect();
  c.once("error", () => lostLocks.add(c));
  try {
    const version = Number((await c.query("show server_version_num")).rows[0].server_version_num);
    check(version >= 160000 && version < 170000);
    check((await c.query("show transaction_read_only")).rows[0].transaction_read_only === (writer ? "off" : "on"));
    await c.query("BEGIN READ ONLY");
    const info = (await c.query(permissions, [writer ? "tl_ogw_writer" : "tl_ogw_reader", writer])).rows[0];
    check(info.ok && (await c.query(shape)).rows[0].fingerprint === expected);
    await c.query("COMMIT");
    check(connected(c));
    return JSON.stringify(info);
  } finally {
    c.release(true);
  }
}

export class CommitUnknown extends Error {}
const lostLocks = new WeakSet<PoolClient>();
export function connected(c: PoolClient) {
  const client = c as PoolClient & { connection: { stream: import("node:net").Socket } };
  return !lostLocks.has(c) && client.connection.stream.writable && !client.connection.stream.destroyed;
}

export async function transaction<T>(pool: Pool, read: boolean, work: (c: PoolClient) => Promise<T>) {
  const c = await pool.connect();
  let broken = false;
  function lost() {
    lostLocks.add(c);
    broken = true;
  }
  c.on("error", lost);
  try {
    await c.query(read ? "BEGIN READ ONLY" : "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
    if (!read) await c.query("SELECT pg_advisory_xact_lock(7710,1)");
    const result = await work(c);
    try {
      check((await c.query("COMMIT")).command === "COMMIT", "UNAVAILABLE");
    } catch {
      throw new CommitUnknown();
    }
    return result;
  } catch (e) {
    broken = true;
    await c.query("ROLLBACK").catch(lost);
    throw e;
  } finally {
    c.off("error", lost);
    c.release(broken);
  }
}
