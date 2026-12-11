# Vendored Preact

The Mission Control preview client (`web/mc-next`) bundles Preact from these files. Nothing is
fetched at build time: no npm install, no CDN.

- Package: `preact` 10.29.8, published 2026-08-01, license MIT (`preact-LICENSE`, the package's `LICENSE`; renamed because the package source filter drops files named `LICENSE`). The bundle carries a one-line MIT notice banner.
- Source: `https://registry.npmjs.org/preact/-/preact-10.29.8.tgz`
- Tarball integrity (npm `dist.integrity`, checked on download):
  `sha512-ej2aVZ+vZ8WO7tvlQWRM9N63A0KzF9q4mWJfDUHgYaIofWY9hu74QdnQrjoPMmZi2/nZ5gN0bJCQF49xQqx09Q==`
- Files, copied unmodified from the tarball:

| File               | From                                 | sha256                                                             |
| ------------------ | ------------------------------------ | ------------------------------------------------------------------ |
| `preact.module.js` | `package/dist/preact.module.js`      | `c30e721ebfdc6e2ad4c18c14d2dfb82667829c8aec27de1207774e3fc16858a8` |
| `hooks.module.js`  | `package/hooks/dist/hooks.module.js` | `a6ee626f2d01570592dd569a792e3f050154aa02890eead8c223fa3ed5aa3d5a` |
| `preact-LICENSE`   | `package/LICENSE`                    | `1fe6958409c8c257a70c587a18b6f7f412b179b456630790d30b2ec9a8e4b7d4` |

`web/mc-next/build.mjs` checks these hashes before every build, so an edited vendor file fails the
freshness check. To upgrade, download the new tarball, verify its integrity against the registry,
copy the same three files, and update this table and `VENDOR_SHA256` in `build.mjs`.
