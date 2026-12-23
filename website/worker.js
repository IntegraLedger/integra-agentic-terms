// The site at agenticterms.integraledger.com. The packages this repository holds are no longer maintained, and the
// site is this one notice, which says what to use instead:
//
//   GET /                        the notice, as a page
//   GET /llms.txt, /llms-full.txt  the notice, as text for AI agents (https://llmstxt.org)
//   GET any other address        410 Gone, with the notice: the pages that were here are gone for good, and the
//                                documentation they held is this repository's docs/
//   GET /robots.txt, /.well-known/security.txt   as every site has them
//
// A request whose Accept header asks for Markdown or plain text at least as much as for HTML, and an address that ends in .md or
// .txt, gets the notice as text. No page runs a script or loads anything.

const ORIGIN = "https://agenticterms.integraledger.com";
const GITHUB = "https://github.com/IntegraLedger";
const REPOSITORY = `${GITHUB}/integra-agentic-terms`;
const DOCS = `${REPOSITORY}/tree/main/docs`;

const RETIRED = ["@integraledger/terms", "@integraledger/terms-mcp", "integraledger-terms"];

/** What takes their place: who it is for, the package's name in each language, and its README. */
const CURRENT = [
  {
    who: "buyer agents",
    what: "to buy from sellers that use the Legal Context Protocol",
    names: ["@integraledger/lcp-buyer"],
    readme: `${GITHUB}/lcp-buyer#readme`,
  },
  {
    who: "sellers and implementers",
    what: "to put the agreement's hash in its standard place in a payment, and to read it back, on each rail and protocol it covers",
    names: ["@integraledger/lcp", "integraledger-lcp"],
    readme: `${GITHUB}/lcp#readme`,
  },
  {
    who: "sellers and implementers",
    what: "to assemble the agreement's record and hash it",
    names: ["@integraledger/lcp-core", "integraledger-lcp-core"],
    readme: `${GITHUB}/lcp-core#readme`,
  },
];

const TITLE = "Integra Agentic Terms is no longer maintained";
const [first, second, python] = RETIRED;

/** The registry a name belongs to: npm's names are scoped. */
const registry = (name) => (name.startsWith("@") ? "npm" : "PyPI");

export const TEXT = `# ${TITLE}

> The packages ${first}, ${second} (npm) and ${python} (PyPI) are no longer maintained. Do not start new work with them. Use the packages below.

## Use instead

${CURRENT.map((c) => `- ${c.names.map((n) => `${n} (${registry(n)})`).join(" and ")}: for ${c.who}, ${c.what}. ${c.readme}`).join("\n")}

## If you still use the old packages

The last versions stay on npm and PyPI, and their documentation stays in their repository: ${DOCS}
`;

const STYLE =
  ":root{color-scheme:light dark}body{max-width:40rem;margin:12vh auto;padding:0 1.25rem;font:1.0625rem/1.6 system-ui,sans-serif}" +
  "h1{font-size:1.75rem;line-height:1.25}h2{font-size:1.125rem;margin-top:2.25rem}li{margin:.75rem 0}code{font-family:ui-monospace,monospace;font-size:.9375em}";
/** The SHA-256 of STYLE, which the policy names: the page's one style, and nothing else, is applied. */
export const STYLE_HASH = "sha256-eZhHhPAdQ5FmZ+0or+KEmJqcGRDFISa9JFV6xwCcA+w=";

const code = (name) => `<code>${name}</code>`;

export const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${TITLE}</title>
<meta name="description" content="The packages are no longer maintained. Buyer agents use @integraledger/lcp-buyer.">
<style>${STYLE}</style>
</head>
<body>
<main>
<h1>${TITLE}</h1>
<p>The packages ${code(first)} and ${code(second)} on npm, and ${code(python)} on PyPI, are no longer maintained. Do not start new work with them.</p>
<h2>Use instead</h2>
<ul>
${CURRENT.map((c) => `<li><a href="${c.readme}">${code(c.names[0])}</a>${c.names[1] ? `, and ${code(c.names[1])} for Python` : ""}: for ${c.who}, ${c.what}.</li>`).join("\n")}
</ul>
<h2>If you still use the old packages</h2>
<p>The last versions stay on npm and PyPI, and <a href="${DOCS}">their documentation</a> stays in their repository.</p>
</main>
</body>
</html>
`;

const ROBOTS = `User-Agent: *
Allow: /
Content-Signal: search=yes, ai-input=yes, ai-train=yes
`;

const DAY = 24 * 60 * 60 * 1000;
/** RFC 9116. Expires is 180 days ahead, at midnight UTC: the address it names is the repository's own form. */
function securityText(now) {
  const expires = new Date(now + 180 * DAY);
  expires.setUTCHours(0, 0, 0, 0);
  return `Contact: ${REPOSITORY}/security/advisories/new
Expires: ${expires.toISOString()}
Policy: ${REPOSITORY}/blob/main/SECURITY.md
Preferred-Languages: en
Canonical: ${ORIGIN}/.well-known/security.txt
`;
}

/** How much a request wants a media type its Accept header names: 0 where it names none of them. A wildcard is no wish. */
function wish(accept, types) {
  let most = 0;
  for (const part of (accept ?? "").toLowerCase().split(",")) {
    const [type, ...parameters] = part.split(";").map((p) => p.trim());
    if (!types.includes(type)) continue;
    const q = Number(parameters.find((p) => p.startsWith("q="))?.slice(2) ?? 1);
    if (q > most) most = q;
  }
  return most;
}
/** Whether a request asks for text at least as much as for a page. A browser asks for text/html alone. */
const wantsText = (accept) => {
  const text = wish(accept, ["text/markdown", "text/x-markdown", "text/plain"]);
  return text > 0 && text >= wish(accept, ["text/html"]);
};

const HTML = "text/html; charset=utf-8";
const PLAIN = "text/plain; charset=utf-8";
const MARKDOWN = "text/markdown; charset=utf-8";

function answer(request, status, type, body, more = {}) {
  const policy =
    type === HTML
      ? `default-src 'none'; style-src '${STYLE_HASH}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
      : "default-src 'none'; frame-ancestors 'none'";
  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers: {
      "Content-Type": type,
      "Cache-Control": "public, max-age=3600",
      "Content-Security-Policy": policy,
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), browsing-topics=()",
      Link: '</llms.txt>; rel="describedby"',
      ...more,
    },
  });
}

export function handle(request, now = Date.now()) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return answer(request, 405, PLAIN, "Only GET and HEAD are answered here.\n", { Allow: "GET, HEAD", "Cache-Control": "no-store" });
  }
  const { pathname } = new URL(request.url);
  if (pathname === "/robots.txt") return answer(request, 200, PLAIN, ROBOTS);
  if (pathname === "/.well-known/security.txt") return answer(request, 200, PLAIN, securityText(now));
  if (pathname === "/llms.txt" || pathname === "/llms-full.txt") return answer(request, 200, PLAIN, TEXT);
  const status = pathname === "/" ? 200 : 410;
  if (pathname.endsWith(".md")) return answer(request, status, MARKDOWN, TEXT);
  if (pathname.endsWith(".txt")) return answer(request, status, PLAIN, TEXT);
  return wantsText(request.headers.get("accept"))
    ? answer(request, status, MARKDOWN, TEXT, { Vary: "Accept" })
    : answer(request, status, HTML, PAGE, { Vary: "Accept" });
}

export default { fetch: (request) => handle(request) };
