//! The host's own PAM stack: `libpam`, asked for one login at a time.
//!
//! The library is found as the first login is verified, never linked: a host
//! without one runs the same program, and refuses each login with the
//! loader's word for why. One handle serves one login, on the thread that
//! verifies it, and is ended before the verdict is answered.
#![expect(
    unsafe_code,
    reason = "PAM is a C interface: the loader finds its five calls, and its stack asks for the \
              password through a function of ours it calls back, each with its SAFETY line"
)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::OnceLock;

use identity::authenticate::AuthenticateError;

use crate::conversation::{Conversation, Prompt};
use crate::stack::{Stack, UNREACHABLE, Verdict};

/// The host's stack.
#[derive(Clone, Copy, Debug, Default)]
pub struct Libpam;

/// `struct pam_message`: what a module asks or says.
#[repr(C)]
struct Message {
    style: c_int,
    text: *const c_char,
}

/// `struct pam_response`: the answer, both of the C allocator's, which the
/// stack frees.
#[repr(C)]
struct Response {
    text: *mut c_char,
    code: c_int,
}

type Asked =
    unsafe extern "C" fn(c_int, *mut *const Message, *mut *mut Response, *mut c_void) -> c_int;

/// `struct pam_conv`: whom the stack asks, and what is handed back to it.
#[repr(C)]
struct Conv {
    asked: Asked,
    talk: *mut c_void,
}

/// `pam_handle_t`, the library's own.
type Handle = *mut c_void;
type Start = unsafe extern "C" fn(*const c_char, *const c_char, *const Conv, *mut Handle) -> c_int;
type Call = unsafe extern "C" fn(Handle, c_int) -> c_int;
type SetItem = unsafe extern "C" fn(Handle, c_int, *const c_void) -> c_int;

/// The library's calls, as the loader found them.
#[derive(Clone, Copy)]
struct Calls {
    start: Start,
    authenticate: Call,
    account: Call,
    set_item: SetItem,
    end: Call,
}

unsafe extern "C" {
    fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
    fn calloc(count: usize, size: usize) -> *mut c_void;
}

/// Every name bound as the library is opened, on both systems.
const RTLD_NOW: c_int = 2;
const SUCCESS: c_int = 0;
/// `PAM_DISALLOW_NULL_AUTHTOK`: an account without a password lets nobody in.
const DISALLOW_NULL: c_int = 1;
/// The most messages one ask carries, `PAM_MAX_NUM_MSG`.
const MOST_MESSAGES: usize = 32;
/// The most octets an answer holds, `PAM_MAX_RESP_SIZE`, its NUL among them.
const MOST_ANSWER: usize = 512;

/// The return codes a login meets, which the two libraries number apart.
mod code {
    use std::ffi::c_int;

    cfg_select! {
        target_os = "linux" => {
            pub(super) const LIBRARY: &std::ffi::CStr = c"libpam.so.0";
            pub(super) const BUFFER: c_int = 5;
            pub(super) const PERMISSION_DENIED: c_int = 6;
            pub(super) const AUTHENTICATION: c_int = 7;
            pub(super) const USER_UNKNOWN: c_int = 10;
            pub(super) const MAX_TRIES: c_int = 11;
            pub(super) const NEW_PASSWORD: c_int = 12;
            pub(super) const ACCOUNT_EXPIRED: c_int = 13;
            pub(super) const CONVERSATION: c_int = 19;
        }
        _ => {
            pub(super) const LIBRARY: &std::ffi::CStr = c"libpam.2.dylib";
            pub(super) const BUFFER: c_int = 5;
            pub(super) const CONVERSATION: c_int = 6;
            pub(super) const PERMISSION_DENIED: c_int = 7;
            pub(super) const MAX_TRIES: c_int = 8;
            pub(super) const AUTHENTICATION: c_int = 9;
            pub(super) const NEW_PASSWORD: c_int = 10;
            pub(super) const USER_UNKNOWN: c_int = 13;
            pub(super) const ACCOUNT_EXPIRED: c_int = 17;
        }
    }
}

/// The loader's word on what it last refused.
fn refused() -> String {
    // SAFETY: it takes nothing, and answers NULL or a C string that stands
    // until this thread's next call of the loader.
    let why = unsafe { dlerror() };
    if why.is_null() {
        return "it was not found".to_string();
    }
    // SAFETY: not NULL, so a C string, read before the loader is called again.
    unsafe { CStr::from_ptr(why) }
        .to_string_lossy()
        .into_owned()
}

/// The library's calls, looked for once in the life of the process: the
/// library stays loaded for as long.
fn calls() -> Result<Calls, AuthenticateError> {
    static CALLS: OnceLock<Result<Calls, String>> = OnceLock::new();
    CALLS
        .get_or_init(|| {
            // SAFETY: the name is a C string. The library's own start runs,
            // which every program that logs a user in runs.
            let library = unsafe { dlopen(code::LIBRARY.as_ptr(), RTLD_NOW) };
            if library.is_null() {
                return Err(refused());
            }
            let found = |name: &CStr| {
                // SAFETY: the library is open and never closed, and the name
                // is a C string.
                let call = unsafe { dlsym(library, name.as_ptr()) };
                if call.is_null() {
                    Err(refused())
                } else {
                    Ok(call)
                }
            };
            let start = found(c"pam_start")?;
            let ours = |name: &CStr| {
                let call = found(name)?;
                // SAFETY: each is `int (*)(pam_handle_t *, int)`, as pam(3)
                // declares the calls this is asked for, and not NULL.
                Ok::<Call, String>(unsafe { std::mem::transmute::<*mut c_void, Call>(call) })
            };
            let set_item = found(c"pam_set_item")?;
            Ok(Calls {
                // SAFETY: pam_start(3)'s own signature, and not NULL.
                start: unsafe { std::mem::transmute::<*mut c_void, Start>(start) },
                authenticate: ours(c"pam_authenticate")?,
                account: ours(c"pam_acct_mgmt")?,
                // SAFETY: pam_set_item(3)'s own signature, and not NULL.
                set_item: unsafe { std::mem::transmute::<*mut c_void, SetItem>(set_item) },
                end: ours(c"pam_end")?,
            })
        })
        .clone()
        .map_err(|why| AuthenticateError::new(format!("{UNREACHABLE}: {why}")))
}

/// Who answers the stack, lent to it for one login.
struct Talk<'a>(&'a mut dyn Conversation);

/// The stack's question put to the conversation, and its answers handed
/// back.
///
/// # Safety
///
/// Called by the stack alone, inside a call that was handed this login's
/// [`Talk`]: `messages` holds `count` of them, `answers` is where the
/// stack reads what it frees, and `talk` is that [`Talk`].
unsafe extern "C" fn asked(
    count: c_int,
    messages: *mut *const Message,
    answers: *mut *mut Response,
    talk: *mut c_void,
) -> c_int {
    let Some(count) = usize::try_from(count)
        .ok()
        .filter(|count| (1..=MOST_MESSAGES).contains(count))
    else {
        return code::CONVERSATION;
    };
    // SAFETY: the login's own, lent to it alone until its calls return.
    let talk = unsafe { &mut *talk.cast::<Talk<'_>>() };
    // SAFETY: the C allocator's; what it zeroes is a response saying nothing.
    let said = unsafe { calloc(count, size_of::<Response>()) }.cast::<Response>();
    if said.is_null() {
        return code::BUFFER;
    }
    // Handed over before it is filled: whatever is answered below, the stack
    // has one array to free, each answer in it whole or NULL.
    // SAFETY: the stack's own place for it.
    unsafe { answers.write(said) };
    for at in 0..count {
        // SAFETY: within the `count` the stack handed.
        let message = unsafe { messages.add(at) };
        // SAFETY: the stack's array of pointers, each to a message.
        let message = unsafe { message.read() };
        // SAFETY: the message stands until this call returns.
        let message = unsafe { &*message };
        let text = if message.text.is_null() {
            String::new()
        } else {
            // SAFETY: a C string, the message's own.
            unsafe { CStr::from_ptr(message.text) }
                .to_string_lossy()
                .into_owned()
        };
        let prompt = match message.style {
            1 => Prompt::EchoOff(&text),
            2 => Prompt::EchoOn(&text),
            3 => Prompt::Error(&text),
            4 => Prompt::Info(&text),
            _ => return code::CONVERSATION,
        };
        let expected = matches!(prompt, Prompt::EchoOff(_) | Prompt::EchoOn(_));
        match talk.0.answer(&prompt) {
            Some(answer) if answer.len() < MOST_ANSWER => {
                // SAFETY: the C allocator's, one octet longer than the
                // answer, all zero, so what is copied in ends in a NUL.
                let copy = unsafe { calloc(answer.len() + 1, 1) }.cast::<u8>();
                if copy.is_null() {
                    return code::BUFFER;
                }
                // SAFETY: as many octets as the answer has, into a place
                // made for one more, which nothing else holds.
                unsafe { ptr::copy_nonoverlapping(answer.as_ptr(), copy, answer.len()) };
                // SAFETY: within the array made for `count`.
                let said = unsafe { said.add(at) };
                let response = Response {
                    text: copy.cast(),
                    code: 0,
                };
                // SAFETY: the array's own place, holding nothing to drop.
                unsafe { said.write(response) };
            }
            None if !expected => {}
            _ => return code::CONVERSATION,
        }
    }
    SUCCESS
}

/// No wait after a wrong password: the stack's own would hold the Receive
/// Location's thread two seconds for each caller that guesses, and how many
/// guesses an account takes is the stack's (`pam_faillock`).
#[cfg(target_os = "linux")]
const extern "C" fn no_wait(_answered: c_int, _microseconds: std::ffi::c_uint, _talk: *mut c_void) {
}

/// What a return code concludes.
///
/// # Errors
///
/// One that is no verdict on the credential: a module that is not there, a
/// stack that failed.
fn concluded(service: &str, answered: c_int) -> Result<Verdict, AuthenticateError> {
    Ok(match answered {
        SUCCESS => Verdict::Success,
        code::AUTHENTICATION => Verdict::AuthenticationError,
        code::USER_UNKNOWN => Verdict::UserUnknown,
        code::ACCOUNT_EXPIRED => Verdict::AccountExpired,
        code::NEW_PASSWORD => Verdict::NewPasswordRequired,
        code::PERMISSION_DENIED => Verdict::PermissionDenied,
        code::MAX_TRIES => Verdict::MaxTries,
        code::CONVERSATION => Verdict::ConversationError,
        other => {
            return Err(AuthenticateError::new(format!(
                "the host's PAM service '{service}' concluded nothing: it answered {other}"
            )));
        }
    })
}

impl Stack for Libpam {
    fn authenticate(
        &self,
        service: &str,
        username: &str,
        conversation: &mut dyn Conversation,
    ) -> Result<Verdict, AuthenticateError> {
        let calls = calls()?;
        let written = |what: &str, text: &str| {
            CString::new(text)
                .map_err(|why| AuthenticateError::new(format!("the {what} holds a NUL: {why}")))
        };
        let named = written("PAM service's name", service)?;
        let user = written("username presented", username)?;
        let mut talk = Talk(conversation);
        let conv = Conv {
            asked,
            talk: (&raw mut talk).cast(),
        };
        let mut handle: Handle = ptr::null_mut();
        // SAFETY: two C strings, the conversation and the place for the
        // handle, each standing until the login has ended below.
        let started = unsafe {
            (calls.start)(
                named.as_ptr(),
                user.as_ptr(),
                &raw const conv,
                &raw mut handle,
            )
        };
        if started != SUCCESS {
            return concluded(service, started).and_then(|_| {
                Err(AuthenticateError::new(format!(
                    "the host's PAM service '{service}' did not start"
                )))
            });
        }
        #[cfg(target_os = "linux")]
        {
            /// `PAM_FAIL_DELAY`.
            const FAIL_DELAY: c_int = 10;
            let wait: extern "C" fn(c_int, std::ffi::c_uint, *mut c_void) = no_wait;
            // SAFETY: the handle just started, and the function its item
            // takes, by pam_fail_delay(3)'s signature. A stack that does not
            // take one keeps its wait.
            unsafe { (calls.set_item)(handle, FAIL_DELAY, wait as *const c_void) };
        }
        // SAFETY: the handle just started.
        let mut answered = unsafe { (calls.authenticate)(handle, DISALLOW_NULL) };
        if answered == SUCCESS {
            // SAFETY: as above; whether the account may log in now.
            answered = unsafe { (calls.account)(handle, DISALLOW_NULL) };
        }
        // SAFETY: the handle ends here, once, and nothing reads it after.
        unsafe { (calls.end)(handle, answered) };
        concluded(service, answered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conversation::Credential;

    /// The host's own stack, asked for an account it has not: what a service
    /// that no file names is, `other`, on every system.
    #[test]
    fn an_account_the_host_does_not_have_is_refused_by_its_own_stack() {
        let name = format!("xmip-nobody-{}", std::process::id());
        let mut credential = Credential::new(&name, "pencil");
        let verdict = Libpam
            .authenticate("xmip-test-no-such-service", &name, &mut credential)
            .expect("the host's stack concludes");
        assert_ne!(verdict, Verdict::Success);
    }

    #[test]
    fn a_name_c_cannot_hold_never_reaches_the_stack() {
        let mut credential = Credential::new("root", "pencil");
        let refused = Libpam
            .authenticate("login", "root\0nobody", &mut credential)
            .expect_err("a NUL");
        assert!(refused.message.contains("NUL"), "{refused}");
    }

    /// The questions a stack asks, answered as `pam_conv(3)` says, and freed
    /// as the stack frees them.
    #[test]
    fn a_password_prompt_is_answered_and_what_is_said_is_kept() {
        let mut credential = Credential::new("alice", "pencil");
        let mut talk = Talk(&mut credential);
        let questions = [
            (4, c"Welcome"),
            (1, c"Password: "),
            (2, c"login: "),
            (3, c"Expires tomorrow"),
        ]
        .map(|(style, text)| Message {
            style,
            text: text.as_ptr(),
        });
        let mut pointers = questions.each_ref().map(ptr::from_ref);
        let mut answers: *mut Response = ptr::null_mut();
        // SAFETY: four messages and their pointers, a place for the answers
        // and this test's own talk, all standing.
        let answered = unsafe {
            asked(
                4,
                pointers.as_mut_ptr(),
                &raw mut answers,
                (&raw mut talk).cast(),
            )
        };
        assert_eq!(answered, SUCCESS);
        // SAFETY: as many answers as were asked, just made.
        let said = unsafe { std::slice::from_raw_parts(answers, 4) };
        assert!(said[0].text.is_null() && said[3].text.is_null());
        for (at, expected) in [(1, c"pencil"), (2, c"alice")] {
            // SAFETY: an answer, a C string.
            assert_eq!(unsafe { CStr::from_ptr(said[at].text) }, expected);
        }
        assert_eq!(credential.said(), ["Welcome", "Expires tomorrow"]);
    }
}
