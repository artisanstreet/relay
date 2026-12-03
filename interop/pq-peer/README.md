# Browser / Rust post-quantum interoperability

Run these from the Relay checkout with Node/pnpm, Rust 1.98, and a Chromium that implements the post-quantum WebCrypto API (Chrome 155 or later):

```sh
cargo +1.98.0 build -j2 --locked --manifest-path interop/pq-peer/Cargo.toml
PQ_CHROMIUM_PATH=/path/to/chrome pnpm run test tests/pq-interop.test.ts
```

The browser creates ephemeral test keys. AWS-LC in Rust verifies the browser's ML-DSA-65 signature, sends its own ML-DSA-65 signature and encapsulates to the browser's ML-KEM-768 public key. Chromium verifies the Rust signature and rejects it for a changed message. The harness compares digests of the two derived test secrets; neither private key is exported.

These are FIPS 203/204 primitive interoperability checks, not a production tunnel or a proposed handshake. The browser API comes from a [WebCrypto draft](https://wicg.github.io/webcrypto-modern-algos/); Chromium support does not imply that other browsers support it. If configured for this test, a browser without the required algorithms fails rather than quietly skipping.

A production design still needs a reviewed hybrid authenticated protocol, supported browser and Rust providers, Core enrollment and grant changes, and version/policy binding at both authenticated endpoints. Old peers must not trigger an automatic fallback when policy requires the new protocol. Run full portal/Editor–Forge interoperability, downgrade, and revocation tests before enabling a new suite. The existing Noise XX transport is unchanged by this test.
