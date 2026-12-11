# Contributing to QuickPay Chain

Thank you for helping improve QuickPay Chain (`QKH-TLV-3S`). Please follow this workflow so upgrades remain safe for Testnet and Mainnet.

## 1. Non-Consensus vs. Consensus Changes
- **Non-Consensus** (CLI/Qt UX, RPC read endpoints, Explorer, storage optimizations, docs, tests):
  - Open an issue or submit a Pull Request directly.
- **Consensus** (block validation, PoW/difficulty, transaction format, fee/reward rules, signature schemes):
  - **Must** start with a QuickPay Improvement Proposal (QIP) using [QIP-TEMPLATE.md](docs/qips/QIP-TEMPLATE.md).
  - **Must** be tested on Testnet first.
  - **Must** activate at an agreed future block height (`active_protocol_at(...)`) so all nodes and miners can upgrade without causing a chain split.

## 2. Pull Request Workflow
1. Fork `https://github.com/quickpaydev/quickpay` and create a feature branch.
2. Make focused, well-tested changes. Never include private keys, wallet files, RPC tokens, or server credentials.
3. Build and run the full C++ test suite before opening a PR:
   ```bash
   cmake --build build --parallel
   ctest --test-dir build --output-on-failure
   ```
4. Complete the checklist in `.github/PULL_REQUEST_TEMPLATE.md`.

## 3. Security Issues
Do **not** open public issues or PRs for security vulnerabilities. See [SECURITY.md](SECURITY.md).
