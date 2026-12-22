<div align="center">
  <img width="128" height="128" src="apps/ec-gpui/assets/app-icons/kingfisher/256x256.png" alt="Kingfisher logo: a kingfisher looking to the right">

  <h1>Kingfisher</h1>

  <p>A native desktop app for analysing, playing and studying chess</p>
</div>

Kingfisher is an open-source chess GUI for macOS, Windows and Linux. It is written in Rust with
[GPUI](https://www.gpui.rs) and based on
[En Croissant](https://github.com/franciscoBSalgueiro/en-croissant) by Francisco Salgueiro.

There is no release yet. To try the app, [build it from source](#building-from-source).

## Features

- Store and analyze your games from [lichess.org](https://lichess.org) and [chess.com](https://chess.com)
- Analyze with several UCI engines at once
- Prepare a repertoire and train it with spaced repetition
- Install and manage engines and databases in the app
- Search a database for a full or partial position

## Building from source

You need a stable Rust toolchain and a C++ compiler (DuckDB is compiled from source). The Linux
packages are listed in [`gpui-preview.yml`](./.github/workflows/gpui-preview.yml).

```bash
EC_GPUI_CHANNEL=stable cargo run --release --manifest-path apps/ec-gpui/Cargo.toml
```

Without `EC_GPUI_CHANNEL=stable` you get the preview build, which has its own name and profile.

Position search needs the AIX DuckDB extension. `node scripts/prepare-aix-extension.mjs` downloads it.

## Repository

- `apps/ec-gpui`: the app, see its [README](./apps/ec-gpui/README.md)
- `crates/`: chess, database, engine, account and other logic without a UI framework
- `docs/`: [architecture](./docs/architecture/README.md), [requirements](./docs/requirements/README.md)
  and [release material](./docs/gpui/README.md)

## Contributing

Please read the [contributing guide](./CONTRIBUTING.md).

## Credits

Kingfisher is a fork of [En Croissant](https://github.com/franciscoBSalgueiro/en-croissant), the
React/Tauri chess GUI by Francisco Salgueiro and its contributors, which also serves as the behaviour
reference. The engine, database and puzzle catalogs come from [encroissant.org](https://www.encroissant.org).
You can [support En Croissant](https://encroissant.org/support) with a donation.

## License

This software is licensed under the [GPL-3.0 License](./LICENSE).
Some bundled chess piece sets are distributed under separate licenses, see the `NOTICE` files in
[`apps/ec-gpui/assets/pieces`](./apps/ec-gpui/assets/pieces).
