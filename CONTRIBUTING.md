# Contributing to zbpf

Thanks for your interest. This is a single-maintainer project. Please open
an issue before starting a large rewrite so we can agree on the direction.

## Pull requests

- Keep pull requests focused and use an imperative title.
- Describe the problem, why the fix works, and how you tested it.
- Format changed Zig files with `zig fmt` and run `zig build test` with
  Zig 0.15.2 before submitting.

Add a fixture for changes to VM behavior or compute-unit accounting. If
matching Agave, cite the source file and line and identify the reference
version. Preserve upstream attribution in [`NOTICE`](NOTICE).
