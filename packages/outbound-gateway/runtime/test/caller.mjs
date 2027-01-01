// Isolated ingress client. Its trust addition is the ephemeral public server certificate.
import { request } from "node:https";

process.on("message", ({ id, port, path, header, body }) => {
  const headers = { "content-type": "application/json" };
  if (header) headers.authorization = header;
  const req = request(
    {
      host: "127.0.0.1",
      port,
      path,
      method: body === undefined ? "GET" : "POST",
      headers,
      rejectUnauthorized: true,
      agent: false,
    },
    (res) => {
      let json = "";
      res.on("data", (b) => {
        json += b;
      });
      res.on("end", () => {
        process.send({ id, status: res.statusCode, body: JSON.parse(json), cache: res.headers["cache-control"] });
      });
    },
  );
  req.on("error", (err) => process.send({ id, error: err.code }));
  req.end(body);
});
