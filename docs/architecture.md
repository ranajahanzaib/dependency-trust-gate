# Architecture

SlopGuard runs as a local Rust CLI. It walks source files or reads staged Git blob content, extracts likely package references, normalizes common Python distribution aliases, queries PyPI/npm metadata, and emits terminal or JSON decisions. Network trouble and missing timestamps produce review states. The Next.js dashboard is a separate demonstration UI populated with synthetic sample records.

Scanned code is read as data and never executed; registry requests contain package identifiers only. The CLI includes TOML policy support. Persistent scan history, similarity analysis, research intelligence, and live dashboard integration are outside the current implementation.
