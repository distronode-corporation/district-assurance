# Review instructions

Failure in district-assurance means a caller is marked verified when they were not, a confirmation is filed that the caller did not give, a payment link is taken twice or for the wrong amount, or the proof trail can be altered after the fact. That's always Important. These are examples, not the whole list.

- A claim about behavior needs a file and a line as evidence.
- If a bug is part of a pattern, say so, so every case gets fixed.
- When verification (`src/verify/`), access (`src/gate/`), filing (`src/file/`) or payment links (`src/pay/`) change, check that each step is still recorded in the ledger (`src/prove/`) and idempotent.
- Read SECURITY.md and SECURITY-MODEL.md before judging anything security-shaped; they state what this repo protects.
- Skip lockfiles (but flag a new package, a changed source or integrity, or an install script in one), and findings that only repeat what a CI check already reports.
- Style and naming are a Nit. Report five of those at most.
