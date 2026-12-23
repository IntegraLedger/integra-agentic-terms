# The notice at agenticterms.integraledger.com

The packages in this repository are no longer maintained. The site that documented them is one notice, which says so and
names the packages to use instead. [`worker.js`](./worker.js) is the whole of it: a Cloudflare Worker that answers `/`
and `/llms.txt` with the notice, and every other address with the same notice and the status `410 Gone`. The
documentation itself stays in [`docs/`](../docs).

`node --test website/worker.test.js`, at the repository root, tests it. A maintainer deploys it with
`npx wrangler deploy -c website/wrangler.toml`.
