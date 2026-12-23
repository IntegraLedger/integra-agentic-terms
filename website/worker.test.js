import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { PAGE, STYLE_HASH, TEXT, handle } from "./worker.js";

const get = (path, headers = {}, method = "GET") =>
  handle(new Request(`https://agenticterms.integraledger.com${path}`, { headers, method }), Date.UTC(2026, 11, 23, 9));
const BROWSER = { accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" };

test("the home page and the files for AI agents say the packages are no longer maintained, and what to use", async () => {
  for (const [path, type] of [["/", "text/html"], ["/llms.txt", "text/plain"], ["/llms-full.txt", "text/plain"]]) {
    const r = get(path, BROWSER);
    const body = await r.text();
    assert.equal(r.status, 200, path);
    assert.ok(r.headers.get("content-type").startsWith(type), path);
    assert.match(body, /no longer maintained/);
    for (const name of ["@integraledger/lcp-buyer", "@integraledger/lcp", "@integraledger/lcp-core", "integraledger-lcp", "integraledger-lcp-core"]) {
      assert.ok(body.includes(name), `${path} names ${name}`);
    }
    for (const at of ["lcp-buyer#readme", "lcp#readme", "lcp-core#readme", "integra-agentic-terms/tree/main/docs"]) {
      assert.ok(body.includes(`https://github.com/IntegraLedger/${at}`), `${path} links ${at}`);
    }
  }
});

test("every other address is gone, in the form it is asked for", async () => {
  const cases = [
    ["/getting-started", BROWSER, "text/html"],
    ["/api/terms", {}, "text/html"],
    ["/guides/", { accept: "*/*" }, "text/html"],
    ["/getting-started", { accept: "text/markdown" }, "text/markdown"],
    ["/getting-started", { accept: "text/markdown, text/html;q=0.8" }, "text/markdown"],
    ["/getting-started", { accept: "text/html, text/markdown;q=0.5" }, "text/html"],
    ["/getting-started", { accept: "text/html;q=0, text/plain" }, "text/markdown"],
    ["/index.md", BROWSER, "text/markdown"],
    ["/guides/llms-full.txt", BROWSER, "text/plain"],
    ["/vectors/buyer-gate.json", {}, "text/html"],
    ["/__proto__", {}, "text/html"],
  ];
  for (const [path, headers, type] of cases) {
    const r = get(path, headers);
    assert.equal(r.status, 410, path);
    assert.ok(r.headers.get("content-type").startsWith(type), `${path} as ${JSON.stringify(headers)}`);
    assert.equal(await r.text(), type === "text/html" ? PAGE : TEXT);
  }
});

test("the home page answers an agent that asks for text with text", async () => {
  const r = get("/", { accept: "text/markdown" });
  assert.equal(r.status, 200);
  assert.equal(await r.text(), TEXT);
  assert.equal(r.headers.get("vary"), "Accept");
});

test("robots.txt lets everyone read, and security.txt holds what RFC 9116 asks", async () => {
  assert.match(await get("/robots.txt").text(), /^User-Agent: \*\nAllow: \/\n/);
  const r = get("/.well-known/security.txt");
  const body = await r.text();
  assert.equal(r.status, 200);
  assert.match(body, /^Contact: https:\/\/github\.com\/IntegraLedger\/integra-agentic-terms\/security\/advisories\/new\n/);
  assert.match(body, /\nExpires: 2027-06-21T00:00:00\.000Z\n/);
});

test("no page runs a script or loads anything, and the policy admits its one style", () => {
  const style = /<style>([\s\S]*?)<\/style>/.exec(PAGE)[1];
  assert.equal(STYLE_HASH, `sha256-${createHash("sha256").update(style).digest("base64")}`);
  assert.doesNotMatch(PAGE, /<script|<img|<link|\son[a-z]+=|javascript:|style="/i);
  for (const [path, headers] of [["/", BROWSER], ["/llms.txt", {}], ["/gone", BROWSER], ["/gone.md", {}], ["/robots.txt", {}]]) {
    const h = get(path, headers).headers;
    assert.match(h.get("content-security-policy"), /^default-src 'none'/);
    assert.doesNotMatch(h.get("content-security-policy"), /unsafe|script-src/);
    assert.equal(h.get("x-content-type-options"), "nosniff");
    assert.match(h.get("strict-transport-security"), /max-age=63072000/);
  }
});

test("HEAD has no body, and no other method is answered", async () => {
  const head = get("/", BROWSER, "HEAD");
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
  const post = get("/", {}, "POST");
  assert.equal(post.status, 405);
  assert.equal(post.headers.get("allow"), "GET, HEAD");
});

test("the notice links no address that does not answer for the packages in use", () => {
  assert.doesNotMatch(TEXT + PAGE, /lcp\.integraledger\.com/);
  assert.match(readFileSync(new URL("./wrangler.toml", import.meta.url), "utf8"), /^name = "integra-agentic-terms-docs"$/m);
});
