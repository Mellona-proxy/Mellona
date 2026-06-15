# Contributing to Mellona

Thank you for your interest in contributing to Mellona! This document provides guidelines for contributions.

## Development Setup

### Prerequisites

- Rust 1.85+ (with `cargo`)
- Node.js 20+ (with `npm`)
- System dependencies: cmake, clang, pkg-config, libssl-dev

### Getting Started

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/mellona.git
   cd mellona
   ```
3. Build the project:
   ```bash
   # Frontend
   cd frontend && npm ci && npm run build && cd ..

   # Backend
   cargo build
   ```
4. Run tests:
   ```bash
   cargo test --workspace
   cd frontend && npm run lint && cd ..
   ```

## How to Contribute

### Bug Reports

- Open an issue with a clear title and description
- Include steps to reproduce, expected behavior, and actual behavior
- Include relevant logs (with sensitive data redacted)

### Feature Requests

- Open an issue describing the feature and its use case
- Tag it with the `enhancement` label

### Pull Requests

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. Make your changes
3. Ensure all tests pass:
   ```bash
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   cd frontend && npm run lint && cd ..
   ```
4. Commit with a descriptive message
5. Open a pull request against `main`

## Code Style

### Rust

- Follow standard Rust formatting (`cargo fmt`)
- No compiler warnings (`cargo clippy`)
- Use `thiserror` for library errors, `anyhow` for application errors
- Use `tracing` for logging, not `println!`

### TypeScript / React

- Follow ESLint rules (`npm run lint`)
- Use functional components with hooks
- Use the existing Shadcn UI component library

## Architecture

```
crates/
├── core/     # Shared business logic, no I/O dependencies
├── db/       # Database access layer (DAO pattern)
├── proxy/    # HTTP reverse proxy (Pingora-based)
├── stream/   # TCP/UDP forwarding
├── acme/     # Certificate automation
├── ddns/     # Dynamic DNS
├── api/      # REST API (Axum handlers)
└── server/   # Entry point, wiring everything together

frontend/     # React SPA (Vite + TanStack Router + Shadcn)
```

## License

By contributing, you agree that your contributions will be licensed under the GNU General Public License v3.0.
