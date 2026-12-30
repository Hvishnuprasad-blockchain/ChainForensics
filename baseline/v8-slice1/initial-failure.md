# Slice 1 initial focused run

Preserved from the original test transcript. The first combined invocation exited `1`. It reported `1 failed, 124 passed in 23.82s` and `89.06%` statement coverage of the two new scoring modules.

Failing test: `test_gateway_auth_default_off_additive_view_and_legacy`.

The assertion expected HTTP `403` and received `200`. The fixture's default token had both `read` and `operate` scopes. The subsequent run supplied a `read`-only token for the denial case. The failure output included a disposable fixture credential, which is omitted from this preserved summary.
