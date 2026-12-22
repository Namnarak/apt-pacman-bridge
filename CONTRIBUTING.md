# Contributing

- Keep repository-specific behavior inside `providers/`.
- Keep APT metadata parsing independent of any specific vendor.
- Do not add automatic execution of Debian maintainer scripts.
- Add tests for metadata parsing, URL validation, package mapping, and failure handling.
- Do not claim broad APT compatibility unless the relevant behavior is tested.
