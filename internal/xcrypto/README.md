# Vendored Go cryptography packages

`argon2` and `blake2b` are unmodified copies of the pure-Go implementations
from [golang.org/x/crypto](https://go.googlesource.com/crypto) (mirror:
github.com/golang/crypto, commit `168022f7de66ec01f60c29eac0e1d2012ebde88c`),
distributed under the BSD-style license in [LICENSE](LICENSE).

Changes: import paths rewritten to this module, build constraints on the
generic implementations removed and the assembly variants omitted, so the code
compiles as portable Go on every platform; `var _ hash.XOF` removed from the
blake2b test (requires Go 1.25). Upstream tests, including the RFC 9106 test
vectors, are kept and run in CI.

They are vendored so that the module has a single third-party dependency
(`modernc.org/sqlite`). Replacing them with `golang.org/x/crypto` is a
one-line import change per file.
