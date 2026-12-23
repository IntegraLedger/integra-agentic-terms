# integra-agentic-terms

**The packages in this repository are no longer maintained. Do not start new work with them.** Use instead:

- [`@integraledger/lcp-buyer`](https://github.com/IntegraLedger/lcp-buyer#readme), for buyer agents: buy from sellers
  that use the Legal Context Protocol;
- [`@integraledger/lcp`](https://github.com/IntegraLedger/lcp#readme) (npm; `integraledger-lcp` on PyPI) and
  [`@integraledger/lcp-core`](https://github.com/IntegraLedger/lcp-core#readme) (npm; `integraledger-lcp-core` on PyPI),
  for sellers and implementers.

The last versions, 0.8.1, stay on npm and PyPI. What follows describes them as they were released.

The buyer side of the Legal Context Protocol: packages that let an agent confirm, before it pays, that the payment it
signs carries the hash of the exact record the seller serves.

## What this repository is

A seller that follows the Legal Context Protocol (LCP) publishes the agreement's record, an **Agentic Transaction
Record (ATR)**, at an `https` link, and advertises its SHA-256, the **ATR hash (H)**, beside its payment request. Where
the payment the buyer approves carries H, that approval is the buyer's acceptance of that exact record; where it does
not, the pairing's statement of what it proves says so.

The packages here are the buyer's half of that pattern. Their centre is the **buyer gate**: it fetches the ATR, compares
the SHA-256 of the served bytes with H, parses those bytes, holds the option paid (and on x402 the buyer's own
request) to what the record's binding slot commits to, and only then builds the payment with that hash.
Before the buyer's own signer is called, `transact` shows the buyer's approver what the signature grants and declines a
payment that would stay payable past its ceiling. After the signer answers, the pairing reads H back from the completed payment, and the gate returns the payment
only if it is the hash of the bytes received, or, where the proof is the agreement payment, without that reading. The
gate holds no keys, judges none of the record's terms, and carries no business or legal logic: what the record says is
for the buyer and its principal to judge. Its checks, their order and the decline each answers are fixed, for both
languages, by the profile [`agentic-terms/profiles/buyer-gate.md`](./agentic-terms/profiles/buyer-gate.md).

It works across payment protocols and rails. Each **pairing** of protocol, scheme and rail (such as
`x402/exact/eip155/eip3009`: x402's `exact` scheme on an EVM chain, paid with an EIP-3009 authorization) has a
**binding**: the field of the pairing's payment, as the protocol's own specification defines that payment, that carries
H. The gate serves every pairing of [`@integraledger/lcp`](https://github.com/IntegraLedger/integra-protocol): x402,
MPP, Spend Permissions, card, AP2, UCP, ACP and ACK, on EVM chains, Tempo, Solana, Stellar, the XRP Ledger, Hedera,
Algorand, Aptos, Sui, NEAR, Starknet, Polkadot, TRON, TON, Cardano, Casper, Concordium, Stacks and Lightning, and over
Cloudflare's batch settlement. Each pairing's registry data also states `confirmed`: whether anything outside the
protocol package has shown the form as its profile defines it. 41 of the 78 are confirmed; the gate builds the others
exactly as their profiles define them, though no seller is yet known to offer them.

## How the packages fit together

```mermaid
flowchart LR
    agent["Your agent"] -->|MCP tools| mcp["@integraledger/terms-mcp"]
    agent -->|TypeScript| terms["@integraledger/terms"]
    agent -->|Python| py["integraledger-terms"]
    mcp --> terms
    terms --> lcp["@integraledger/lcp"]
    vectors[("Shared vectors")] -.->|fix the rules| terms
    vectors -.->|fix the rules| py
```

- **`@integraledger/terms`** is the buyer gate in TypeScript. It takes its bindings, one per pairing, from
  `@integraledger/lcp`, the protocol package in [integra-protocol](https://github.com/IntegraLedger/integra-protocol).
- **`@integraledger/terms-mcp`** serves the gate's operations as MCP tools, with a skill that tells an agent how to use
  them. Each tool call is one call of `@integraledger/terms`.
- **`integraledger-terms`** is the same gate in Python, with its own bindings. It is a second implementation of the
  same rules, not a wrapper.
- **The shared vectors**, shipped in `@integraledger/lcp`'s `vectors/` directory, fix the rules byte for byte, and
  `agentic-terms/vectors/buyer-gate.json` the gate's own checks. Both gates run every vector for the pairings and buyer
  rules they serve, and must produce the same hashes, the same requests and the same declines.

## Packages

| Package | Folder | What it is | Install |
| --- | --- | --- | --- |
| [`@integraledger/terms`](./agentic-terms) | `agentic-terms/` | The buyer gate for TypeScript agents. | `npm install @integraledger/terms@0.8.1 @integraledger/lcp@0.9.1` |
| [`@integraledger/terms-mcp`](./agentic-terms-mcp) | `agentic-terms-mcp/` | The gate as MCP tools (`terms-mcp`), and the skill `confirming-the-atr-hash-before-paying`. | `npx -y @integraledger/terms-mcp@0.8.1` |
| [`integraledger-terms`](./agentic-terms-py) | `agentic-terms-py/` | The buyer gate for Python agents (module `integraledger_terms`). | `pip install integraledger-terms==0.8.1` |

Each package's README is complete on its own: concepts, a quickstart that runs as printed, every flow, the API and the
pairings it serves.

## Quickstart

- **Your agent is TypeScript:** start with [`@integraledger/terms`](./agentic-terms#quickstart).
  `transact(offer, binding, signer, fetch, { approver, resourceRequest })` compares, checks, shows your approver each
  signing and signs the payment in one call, returning it for you to send; for a pairing that needs an agreement
  payment, the first call returns it for your agent's approval, and a second call, with `approved`, pays it and signs
  the payment.
- **Your agent is Python:** start with [`integraledger-terms`](./agentic-terms-py#quickstart).
  `await transact(offer, binding, signer, client, approver=…, resource_request=…)` does the same, with `approved=…` on
  the second call.
- **Your agent uses MCP tools:** add [`@integraledger/terms-mcp`](./agentic-terms-mcp#install) to its client, and
  give it the skill.

The [documentation](./docs) goes further: [concepts](./docs/concepts.md), a
[getting-started walk-through](./docs/getting-started.md), a guide for each flow, the
[security model](./docs/security-model.md) and the full reference, including
[every pairing](./docs/reference/pairings.md) and [every decline code](./docs/reference/declines.md).

## Building and testing

You need Node.js 26.13.1 (`.node-version`), pnpm 12.11.2 (the `packageManager` field) and, for the Python package,
[uv](https://docs.astral.sh/uv/). These are the commands CI runs:

```sh
pnpm install --frozen-lockfile
pnpm -r --if-present run build
pnpm -r --if-present run typecheck
pnpm -r --if-present run test

cd agentic-terms-py
uv run --locked --python 3.11 pytest -q
uv run --locked --python 3.14 pytest -q
uv run --locked --python 3.14 mypy --strict src tests
cd ..

node scripts/docs.mjs check
```

- The TypeScript tests, and the Python tests, run the shared vectors. The Python tests read them from
  `agentic-terms/node_modules/@integraledger/lcp/vectors`, so run `pnpm install` first.
- `node scripts/docs.mjs check` checks the samples in the READMEs, the skill and `docs/` against the packages you just
  built. It type-checks each TypeScript sample and compiles each Python one, runs every sample not marked `no-run`, and
  compares a run's printed output with the output shown after it. It parses each JSON sample, and checks the generated
  pairing tables against the code's registries. Shell blocks are not run. After you change a pairing, run
  `node scripts/docs.mjs generate`.
- `website/` is the notice at [agenticterms.integraledger.com](https://agenticterms.integraledger.com), which says that
  the packages are no longer maintained; see its README.

## Contributing

The packages are no longer maintained, so new features are not taken here. [CONTRIBUTING.md](./CONTRIBUTING.md) says how
the repository is built and tested. Every commit must carry a Developer
Certificate of Origin sign-off:

```sh
git commit -s -m "Describe what the change does"
```

`-s` adds the `Signed-off-by:` line that certifies you wrote the change or have the right to submit it under this
repository's license ([developercertificate.org](https://developercertificate.org)). On every push to `main`, CI reads
every commit in `main`'s history and fails if a commit has no `Signed-off-by:` trailer or its message matches the agent
pattern in `.github/workflows/ci.yml`. It runs after the push and cannot hold a commit back.

This project follows the [Contributor Covenant](./CODE_OF_CONDUCT.md).

## Security

Report a bug in a public [issue](https://github.com/IntegraLedger/integra-agentic-terms/issues). Report a vulnerability
privately, through GitHub's
[private vulnerability reporting](https://github.com/IntegraLedger/integra-agentic-terms/security/advisories/new) on this
repository; never in a public issue. See [SECURITY.md](./SECURITY.md).

## License

[Apache-2.0](./LICENSE)
