# Rust integration for Zeek

This crate provides tools to integrate Rust code into Zeek as a plugin.

## Automatic plugin setup

To automatically bootstrap a Rust crate which can be loaded as a Zeek plugin use
the plugin template for
[`cargo generate`](https://cargo-generate.github.io/cargo-generate/index.html) in
this repository.

```console
cargo generate --git https://github.com/bbannier/zeek-plugin template
```

The generated project comes with a `Makefile` to simplify typical plugin
workflows, e.g.,

```console
$ make test
...
all 1 tests successful
```
