# xmip-core-authenticate-pam

Authenticate by PAM, inward: a user and password through a Pluggable Authentication Modules conversation. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `PamAuthenticator` answers the stack's prompts with the `password` proof of a `username` claim and turns its conclusion into a verdict: `PAM_SUCCESS` proves the claim, `PAM_AUTH_ERR` and `PAM_USER_UNKNOWN` refuse it alike, and an expired account or a stack that will not be asked again is refused with PAM's name for it.
- **Outward**, nothing: PAM decides a login on the host and presents nothing to a far side.

**Not built: the binding to `libpam`.** The host facility is the `Stack` trait, and an authenticator given no stack refuses every login, saying why, on every operating system. `InProcess` is a stack in the process, which the tests prove the conversation against. Calling `libpam` takes unsafe code, which ADR-0050's amendment of 2026-09-25 allows in one named file of the crate; none is written.

The module declares its mechanism, `pam` (`mechanism()`), so a Receive Location can say which verifier it takes. `xmip-service` does not link it (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
