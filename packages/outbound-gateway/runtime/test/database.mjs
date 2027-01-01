import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { Client } from "pg";

const owner = "tl_ogw_owner";
const writer = "tl_ogw_writer";
const reader = "tl_ogw_reader";
const roles = [owner, writer, reader];

export async function database(config, run) {
  if (config.host !== "127.0.0.1" || config.port !== 55432) process.exit(99);
  const database = `ogw_dev_${randomBytes(10).toString("hex")}`;
  const settings = {
    host: config.host,
    port: config.port,
    database: "postgres",
    user: config.superuser.username,
    password: config.superuser.password,
  };
  const master = new Client(settings);
  const admin = new Client({ ...settings, database });
  let created = false;
  let installed = false;
  await master.connect();
  async function vacant() {
    const result = await master.query("select 1 from pg_roles where rolname=any($1)", [roles]);
    return result.rowCount === 0;
  }
  try {
    const version = (await master.query("show server_version_num")).rows[0].server_version_num;
    if (version !== "160016" || !(await vacant())) throw Error("sandbox preconditions");
    await master.query(`create database ${database} encoding 'UTF8' template template0`);
    created = true;
    await admin.connect();
    await admin.query(readFileSync(new URL("../../migrations/001_ogw_init.sql", import.meta.url), "utf8"));
    installed = true;
    const dsns = {};
    for (const user of [writer, reader]) {
      const value = randomBytes(24).toString("hex");
      await admin.query(`alter role ${user} password '${value}'`);
      dsns[user] = `postgresql://${user}:${value}@${config.host}:${config.port}/${database}`;
    }
    console.log("pg", version, "migration=COMMIT");
    await run(admin, dsns[writer], dsns[reader]);
  } finally {
    try {
      await admin.end();
      if (created) await master.query(`drop database ${database}`);
      if (installed) await master.query(`drop role ${roles.join(",")}`);
      const remains = (await master.query("select 1 from pg_database where datname=$1", [database])).rowCount;
      console.log("cleanup db_remaining=%d roles_vacant=%s", remains, await vacant());
      assert(!remains && (!installed || (await vacant())), "cleanup");
    } finally {
      await master.end();
    }
  }
}
