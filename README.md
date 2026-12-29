# xmip-core-authenticate-pam

Authenticate by PAM, inward: a user and password through a Pluggable Authentication Modules conversation. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `PamAuthenticator` answers the stack's prompts with the `password` proof of a `username` claim and turns its conclusion into a verdict: `PAM_SUCCESS` proves the claim, `PAM_AUTH_ERR` and `PAM_USER_UNKNOWN` refuse it alike, and an expired account or a stack that will not be asked again is refused with PAM's name for it.
- **Outward**, nothing: PAM decides a login on the host and presents nothing to a far side.

The host facility is the `Stack` trait: the host's own `libpam` on Linux and macOS, found as the first login is verified and called from `src/libpam.rs`, the crate's one file of unsafe code; a host without the library, and Windows, refuse every login saying why. A wrong password is answered without the stack's two-second wait on Linux: how many guesses an account takes is the stack's to say (`pam_faillock`). `InProcess` is a stack in the process, which the tests prove the conversation against.

The module declares its mechanism, `pam` (`mechanism()`), so a Receive Location can say which verifier it takes. `xmip-service` does not link it (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
