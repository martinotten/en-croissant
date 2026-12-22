# Contributing

Bugs and ideas for the original React/Tauri app belong in the
[upstream repository](https://github.com/franciscoBSalgueiro/en-croissant). This fork contains only the
native Rust app.

## Development

There is no Cargo workspace: the app and each crate have their own manifest and lockfile.

```bash
cargo run  --manifest-path apps/ec-gpui/Cargo.toml
cargo test --locked --manifest-path apps/ec-gpui/Cargo.toml
cargo test --locked --all-features --manifest-path crates/ec-domain/Cargo.toml
```

Node is needed only for a few build and quality scripts. They use no packages.

## Before opening a pull request

- Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and the tests of every crate you changed.
- Check the [quality gates](./quality/README.md): changed code needs at least 90 % line coverage and a
  mutation score of at least 95 %.
- Interface text lives in `crates/ec-i18n/translations`. Every English key needs a non-empty German and
  French translation.
- Record decisions that are hard to reverse in the
  [architecture decisions](./docs/architecture/09_architecture_decisions.md).
