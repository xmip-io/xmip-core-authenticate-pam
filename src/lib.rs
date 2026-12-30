//! Authenticate by PAM: a username and password through the host's PAM
//! stack, refusing where the host has none.
//!
//! Pluggable Authentication Modules are how a Unix host decides a login:
//! a service name picks a stack of modules, the modules ask for what they
//! need through a conversation, and the stack concludes. The first gate
//! reads the name and calls it a `username` claim, with the password riding
//! on `Presented::proof` under `password`. This gate is the application's
//! side: it answers the stack's prompts with the presented password and
//! turns the stack's conclusion into a verdict — `PAM_SUCCESS` proves the
//! claim, `PAM_AUTH_ERR` and `PAM_USER_UNKNOWN` refuse it alike, and an
//! expired account or a stack that will not be asked again is refused with
//! PAM's name for it and whatever the stack said.
//!
//! The host facility is the [`Stack`] trait (ADR-0050, amendment
//! 2026-09-16). On Linux and macOS it is the host's own `libpam`, found as
//! the first login is verified and called from the one file of this crate
//! that may hold unsafe code; [`Unreachable`] stands in its place on
//! Windows, which has no PAM, and refuses every login saying so.
//! [`InProcess`] is a stack that lives in the process, which the tests prove
//! the conversation against. The mechanism keeps its own
//! name, `pam`, so an Acceptance can say which verifier a Location uses.

pub mod conversation;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod libpam;
pub mod stack;

pub use conversation::{Conversation, Credential, Prompt};
pub use stack::{InProcess, Stack, UNREACHABLE, Unreachable, Verdict};

use std::fmt;

use context::Verified;
use identity::authenticate::{AuthenticateError, Authenticator};
use identity::identify::Presented;
use identity::identify::evidence::PASSWORD;
use xcore::{Assurance, IdentityClass, Layer, Mechanism};

/// The mechanism this module implements, declared here: a user name and
/// password proven by the host's PAM stack.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "pam",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// Verifies a `username` claim with a `password` proof through a PAM stack.
pub struct PamAuthenticator {
    service: String,
    stack: Box<dyn Stack>,
}

impl PamAuthenticator {
    /// Authenticates for `service`, the name of a file under `/etc/pam.d`,
    /// against the host's own stack; every login is refused with the reason
    /// where the host has none.
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            stack: cfg_select! {
                any(target_os = "linux", target_os = "macos") => Box::new(libpam::Libpam),
                _ => Box::new(Unreachable),
            },
        }
    }

    /// The stack to authenticate through.
    #[must_use]
    pub fn with_stack(mut self, stack: impl Stack + 'static) -> Self {
        self.stack = Box::new(stack);
        self
    }

    /// The PAM service this authenticates for.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl Authenticator for PamAuthenticator {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        identity::authenticate::account::user_claim(presented, &self.mechanism())?;
        let password = presented.proof(PASSWORD).ok_or_else(|| {
            AuthenticateError::new(format!(
                "no '{PASSWORD}' proof was presented with the username '{}'",
                presented.value
            ))
        })?;
        if presented.value.is_empty() {
            return Err(AuthenticateError::new("the username presented is empty"));
        }
        let mut credential = Credential::new(&presented.value, password);
        let verdict = self
            .stack
            .authenticate(&self.service, &presented.value, &mut credential)?;
        match verdict {
            Verdict::Success => Ok(Verified::Proven),
            Verdict::AuthenticationError | Verdict::UserUnknown => Ok(Verified::Refused),
            other => {
                let mut message = format!(
                    "the PAM service '{}' concluded {}",
                    self.service,
                    other.name()
                );
                let mut separator = ": ";
                for said in credential.said() {
                    message.push_str(separator);
                    message.push_str(said);
                    separator = "; ";
                }
                Err(AuthenticateError::new(message))
            }
        }
    }
}

/// The service alone: the stack is the host's.
impl fmt::Debug for PamAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PamAuthenticator")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use identity::authenticate::mechanism;
    use identity::authenticate::store::CredentialStore;
    use identity::authenticate::{Acceptance, PartyRegistry, Refusal, authenticate};
    use std::assert_matches;
    use xcore::{PartyId, Purpose};

    fn verifier() -> PamAuthenticator {
        let store = CredentialStore::from_entries(64, [("alice", "pencil"), ("old", "pencil")]);
        PamAuthenticator::new("xmip").with_stack(InProcess::new("xmip", store).with_expired("old"))
    }

    fn claim(username: &str, password: &str) -> Presented {
        Presented::passed(mechanism::username(), username).with_proof(PASSWORD, password)
    }

    #[test]
    fn where_no_stack_is_reachable_a_login_is_refused_with_the_reason() {
        let verifier = PamAuthenticator::new("login").with_stack(Unreachable);
        let failure = verifier
            .verify(&claim("alice", "pencil"))
            .expect_err("the login should be refused");
        assert!(
            failure
                .message
                .starts_with("no PAM stack is reachable on this host"),
            "{}",
            failure.message
        );
        assert!(failure.message.contains("'login'"), "{}", failure.message);
        assert_eq!(verifier.service(), "login");
        assert_eq!(verifier.mechanism().name(), "pam");
    }

    #[test]
    fn through_the_in_process_stack_the_right_password_proves_the_username() {
        let verifier = verifier();
        assert_eq!(
            verifier
                .verify(&claim("alice", "pencil"))
                .expect("the stack should conclude on the claim"),
            Verified::Proven
        );
        // A claim the first gate already filed under this mechanism reads too.
        let filed = Presented::passed(mechanism(), "alice").with_proof(PASSWORD, "pencil");
        assert_eq!(
            verifier
                .verify(&filed)
                .expect("the stack should conclude on the claim"),
            Verified::Proven
        );
    }

    #[test]
    fn a_wrong_password_and_an_unknown_user_are_refused_alike() {
        let verifier = verifier();
        assert_eq!(
            verifier
                .verify(&claim("alice", "pen"))
                .expect("the stack should conclude on the claim"),
            Verified::Refused
        );
        assert_eq!(
            verifier
                .verify(&claim("mallory", "pencil"))
                .expect("the stack should conclude on the claim"),
            Verified::Refused
        );
    }

    #[test]
    fn an_expired_account_is_refused_with_pams_name_and_what_the_stack_said() {
        let failure = verifier()
            .verify(&claim("old", "pencil"))
            .expect_err("the login should be refused");
        assert_eq!(
            failure.message,
            "the PAM service 'xmip' concluded PAM_ACCT_EXPIRED: the account 'old' has expired"
        );
    }

    #[test]
    fn a_missing_proof_and_another_mechanism_are_refused_by_name() {
        let bare = Presented::passed(mechanism::username(), "alice");
        let failure = verifier()
            .verify(&bare)
            .expect_err("the login should be refused");
        assert!(
            failure.message.contains("'password' proof"),
            "{}",
            failure.message
        );
        // A Basic credential is another verifier's proof, not this one's.
        let basic = Presented::passed(mechanism::username(), "alice")
            .with_proof("basic.credential", "YWxpY2U6cGVuY2ls");
        assert!(verifier().verify(&basic).is_err());

        let key = Presented::passed(mechanism::api_key(), "k-1").with_proof("api-key", "s");
        let failure = verifier()
            .verify(&key)
            .expect_err("the login should be refused");
        assert!(failure.message.contains("'api-key'"), "{}", failure.message);
    }

    struct Registry;

    impl PartyRegistry for Registry {
        fn resolve(&self, mechanism: &str, _purpose: Purpose, value: &str) -> Option<PartyId> {
            (mechanism == "pam" && value == "alice").then(|| PartyId::new(3))
        }
    }

    #[test]
    fn through_the_gate_the_refusal_carries_the_reason_to_the_operator() {
        let acceptance = Acceptance::closed().accepting(&mechanism());
        let filed = Presented::passed(mechanism(), "alice").with_proof(PASSWORD, "pencil");

        let bound = verifier();
        let identity = authenticate(&acceptance, &[&bound], &Registry, &filed)
            .expect("the proven claim should be accepted");
        assert_eq!(identity.party_id, Some(PartyId::new(3)));

        let unbound = PamAuthenticator::new("xmip").with_stack(Unreachable);
        let refusal = authenticate(&acceptance, &[&unbound], &Registry, &filed)
            .expect_err("the login should be refused");
        assert_matches!(
            &refusal,
            Refusal::NotProven { detail, .. } if detail.contains(UNREACHABLE),
            "{refusal}"
        );
    }
}
