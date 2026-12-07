//! The real Mac: CoreGraphics for presence, LocalAuthentication for Touch
//! ID, `terminal-notifier` for notifications, `open` for the page, and
//! Accessibility with keyboard events for the `logins` server

use std::{
    ffi::c_void,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use block2::RcBlock;
use objc2::{rc::Retained, runtime::Bool};
use objc2_core_foundation::{CFBoolean, CFString, CFType};
use objc2_core_graphics::{
    CGEventSource, CGEventSourceStateID, CGEventType, CGSessionCopyCurrentDictionary,
};
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAError, LAPolicy};
use tokio::{process::Command, sync::oneshot};

use super::{Mac, MacError, MacNotification, TouchId, screen};
use crate::{
    logins::{FieldRule, FillError, FocusedField},
    notify::BoxFuture,
};

/// Where Homebrew installs `terminal-notifier` on Apple silicon and Intel;
/// a LaunchAgent's `PATH` holds neither
const TERMINAL_NOTIFIER: [&str; 2] = [
    "/opt/homebrew/bin/terminal-notifier",
    "/usr/local/bin/terminal-notifier",
];
/// `kCGAnyInputEventType`: the most recent input of any kind
const ANY_INPUT: CGEventType = CGEventType(u32::MAX);
/// Pause after a prompt closes before the next queued one may show
const PROMPT_GAP: Duration = Duration::from_secs(1);
/// Longest an abandoned prompt is waited for to confirm it left the screen
/// before the next one may show anyway
const ABANDON_WAIT: Duration = Duration::from_secs(5);

/// The Mac the daemon runs on
#[derive(Default)]
pub struct MacOs {
    /// One Touch ID prompt at a time, a gap apart
    prompts: PromptQueue,
}

impl MacOs {
    /// The Mac, as seen from a LaunchAgent in the owner's login session
    pub fn new() -> Self {
        Self::default()
    }
}

/// Whether the login session's screen is locked; a session that cannot be
/// read counts as locked, so the request goes to the phone
fn screen_locked() -> bool {
    let Some(session) = CGSessionCopyCurrentDictionary() else {
        return true;
    };
    // the key is present only while the screen is locked
    let key = CFString::from_static_str("CGSSessionScreenIsLocked");
    let value = unsafe { session.value((&*key as *const CFString).cast::<c_void>()) };
    let value = unsafe { value.cast::<CFType>().as_ref() };

    value
        .and_then(CFType::downcast_ref::<CFBoolean>)
        .is_some_and(CFBoolean::as_bool)
}

fn idle() -> Duration {
    let seconds = CGEventSource::seconds_since_last_event_type(
        CGEventSourceStateID::CombinedSessionState,
        ANY_INPUT,
    );

    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX)
}

/// Hands out Touch ID prompts one at a time, with [`PROMPT_GAP`] between
/// the end of one and the start of the next, however the first ended
///
/// A prompt that appears right as another closes could catch a touch meant
/// for the one that closed, including one taken down because its request
/// was denied on the page
#[derive(Default)]
struct PromptQueue(Arc<tokio::sync::Mutex<Option<Instant>>>);

/// The right to show one prompt; dropping it, by finishing or by being
/// cancelled, starts the gap
struct Turn(tokio::sync::OwnedMutexGuard<Option<Instant>>);

impl PromptQueue {
    async fn turn(&self) -> Turn {
        let ended = Arc::clone(&self.0).lock_owned().await;
        if let Some(ended) = *ended {
            tokio::time::sleep_until((ended + PROMPT_GAP).into()).await;
        }

        Turn(ended)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        *self.0 = Some(Instant::now());
    }
}

/// Keeps `turn` until `gone` resolves or [`ABANDON_WAIT`] passes, so the
/// next prompt never starts while an abandoned one may still be on screen
///
/// Without a runtime to wait on, the turn is released at once
fn hold_until_gone(turn: Turn, gone: impl Future + Send + 'static) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };

    runtime.spawn(async move {
        let _ = tokio::time::timeout(ABANDON_WAIT, gone).await;
        drop(turn);
    });
}

/// An `LAContext` that can cross threads, and is invalidated when dropped
/// so a prompt nobody waits for leaves the screen
struct Context(Retained<LAContext>);

// SAFETY: LAContext is not main-thread-only, and Apple documents
// `invalidate` as the way to end an evaluation from elsewhere; the context
// is only messaged from the task that owns this wrapper
unsafe impl Send for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        // ends a prompt still showing; after the reply it does nothing
        unsafe { self.0.invalidate() };
    }
}

/// A prompt on screen, with the turn that allowed it
///
/// Dropped before the prompt was answered, it takes the prompt down and keeps
/// the turn until the system reports the evaluation over. Asking for the
/// next prompt before that can fail at once, because the old one still
/// holds the screen
struct Showing {
    context: Context,
    reply: Option<oneshot::Receiver<Reply>>,
    turn: Option<Turn>,
}

impl Showing {
    /// Waits for the owner's answer; a sender dropped without one counts as a
    /// failed prompt
    async fn answer(&mut self) -> Reply {
        let Some(reply) = self.reply.as_mut() else {
            return Err(LAError(0));
        };
        let answer = reply.await.unwrap_or(Err(LAError(0)));
        self.reply = None;

        answer
    }
}

impl Drop for Showing {
    fn drop(&mut self) {
        // answered: nothing is left on screen
        let (Some(reply), Some(turn)) = (self.reply.take(), self.turn.take()) else {
            return;
        };

        tracing::info!("a Touch ID prompt nobody waits for is being taken down");
        // `Context` invalidates again on drop, which does nothing; doing it
        // here puts it before the wait
        unsafe { self.context.0.invalidate() };
        hold_until_gone(turn, reply);
    }
}

/// How an evaluation ended
type Reply = Result<(), LAError>;

/// Policies tried in order: Touch ID or Apple Watch first (no password button
/// while biometrics or a Watch work), then Apple Watch alone (works even while
/// Touch ID is locked out), then macOS password (`DeviceOwnerAuthentication`,
/// which also clears Touch ID lockout and works without a Touch ID sensor or
/// in clamshell mode)
const POLICIES: [LAPolicy; 3] = [
    LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion,
    LAPolicy::DeviceOwnerAuthenticationWithCompanion,
    LAPolicy::DeviceOwnerAuthentication,
];

fn policy_name(policy: LAPolicy) -> &'static str {
    match policy {
        LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion => "biometrics_or_companion",
        LAPolicy::DeviceOwnerAuthenticationWithCompanion => "companion",
        LAPolicy::DeviceOwnerAuthentication => "device_owner_authentication",
        LAPolicy::DeviceOwnerAuthenticationWithBiometrics => "biometrics",
        _ => "other",
    }
}

/// Whether an error from a biometrics or companion policy should try the next
/// policy in [`POLICIES`]; user cancels, system cancels and non-interactive
/// sessions never fall back
fn can_fallback(error: LAError) -> bool {
    matches!(
        error,
        LAError::AuthenticationFailed
            | LAError::BiometryLockout
            | LAError::BiometryNotAvailable
            | LAError::BiometryNotEnrolled
            | LAError::BiometryNotPaired
            | LAError::BiometryDisconnected
            | LAError::CompanionNotAvailable
    )
}

/// Picks the first policy in `POLICIES[start..]` that `can_evaluate` accepts
fn pick_policy(
    start: usize,
    mut can_evaluate: impl FnMut(LAPolicy) -> Result<(), LAError>,
) -> Result<(usize, LAPolicy), LAError> {
    let mut last_error = LAError::BiometryNotAvailable;
    for (offset, &policy) in POLICIES.get(start..).unwrap_or_default().iter().enumerate() {
        match can_evaluate(policy) {
            Ok(()) => return Ok((start + offset, policy)),
            Err(error) => {
                tracing::info!(
                    policy = policy_name(policy),
                    code = error.0,
                    "macOS authentication policy is not available"
                );
                last_error = error;
                if !can_fallback(error) {
                    return Err(error);
                }
            }
        }
    }

    Err(last_error)
}

fn evaluate_from(
    start: usize,
    reason: &str,
    cancel: &str,
) -> Result<(usize, LAPolicy, Context, oneshot::Receiver<Reply>), TouchId> {
    let context = Context(unsafe { LAContext::new() });
    let Ok((index, policy)) = pick_policy(start, |policy| {
        unsafe { context.0.canEvaluatePolicy_error(policy) }.map_err(|error| LAError(error.code()))
    }) else {
        return Err(TouchId::Unavailable);
    };

    unsafe {
        // keep biometrics and Apple Watch prompts free of a password button;
        // password is used only when those policies are unavailable or locked out
        if policy != LAPolicy::DeviceOwnerAuthentication {
            context
                .0
                .setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        }
        context
            .0
            .setLocalizedCancelTitle(Some(&NSString::from_str(cancel)));
    }
    if policy == LAPolicy::DeviceOwnerAuthentication {
        tracing::info!("Touch ID and Apple Watch are unavailable; falling back to macOS password");
    }

    let (sender, receiver) = oneshot::channel::<Reply>();
    // the block must be `Fn`, and a sender is used once
    let sender = Mutex::new(Some(sender));
    let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
        let reply = if success.as_bool() {
            Ok(())
        } else {
            let code = unsafe { error.as_ref() }.map_or(0, |error| error.code());
            Err(LAError(code))
        };
        let sender = sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(sender) = sender {
            let _ = sender.send(reply);
        }
    });
    let reason = NSString::from_str(reason);
    unsafe {
        context
            .0
            .evaluatePolicy_localizedReason_reply(policy, &reason, &reply);
    }

    Ok((index, policy, context, receiver))
}

/// What a finished evaluation means; only a successful authentication approves
fn answer_for(reply: Reply) -> TouchId {
    match reply {
        Ok(()) => TouchId::Approved,
        Err(LAError::UserCancel | LAError::UserFallback) => TouchId::Review,
        Err(error @ (LAError::SystemCancel | LAError::AppCancel)) => {
            tracing::info!(code = error.0, "Touch ID prompt was cancelled");

            TouchId::Away
        }
        Err(error) => {
            tracing::info!(code = error.0, "Touch ID prompt failed");

            TouchId::Unavailable
        }
    }
}

impl Mac for MacOs {
    fn present(&self, idle_limit: Duration) -> BoxFuture<'_, bool> {
        Box::pin(async move { !screen_locked() && idle() < idle_limit })
    }

    fn touch_id<'a>(&'a self, reason: &'a str, cancel: &'a str) -> BoxFuture<'a, TouchId> {
        Box::pin(async move {
            let mut turn = Some(self.prompts.turn().await);
            let mut start = 0;
            loop {
                let (index, policy, context, reply) = match evaluate_from(start, reason, cancel) {
                    Ok(started) => started,
                    Err(answer) => return answer,
                };
                let mut showing = Showing {
                    context,
                    reply: Some(reply),
                    turn: turn.take(),
                };
                let reply = showing.answer().await;
                match reply {
                    Err(error) if index + 1 < POLICIES.len() && can_fallback(error) => {
                        tracing::info!(
                            policy = policy_name(policy),
                            code = error.0,
                            "macOS authentication prompt failed; trying fallback policy"
                        );
                        turn = showing.turn.take();
                        drop(showing);
                        start = index + 1;
                    }
                    other => return answer_for(other),
                }
            }
        })
    }

    fn notify<'a>(
        &'a self,
        notification: &'a MacNotification,
    ) -> BoxFuture<'a, Result<(), MacError>> {
        Box::pin(async move {
            let program = TERMINAL_NOTIFIER
                .iter()
                .find(|path| Path::new(path).is_file())
                .ok_or_else(|| {
                    MacError(
                        "terminal-notifier is not installed; run `brew install \
                         terminal-notifier`"
                            .to_owned(),
                    )
                })?;
            let mut command = Command::new(program);
            command
                .args(["-title", &notification.title])
                .args(["-message", &notification.message])
                .args(["-sound", "default"]);
            if let Some(click) = &notification.click {
                command.args(["-open", click]);
            }
            let status = command
                .status()
                .await
                .map_err(|error| MacError(format!("terminal-notifier did not start: {error}")))?;
            if !status.success() {
                return Err(MacError(format!("terminal-notifier exited with {status}")));
            }

            Ok(())
        })
    }

    fn open<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<(), MacError>> {
        Box::pin(async move {
            let status = Command::new("/usr/bin/open")
                .arg(url)
                .status()
                .await
                .map_err(|error| MacError(format!("open did not start: {error}")))?;
            if !status.success() {
                return Err(MacError(format!("open exited with {status}")));
            }

            Ok(())
        })
    }
    fn focused_field(&self) -> BoxFuture<'_, Result<FocusedField, FillError>> {
        Box::pin(blocking(screen::focused_field))
    }

    fn fill<'a>(
        &'a self,
        text: &'a str,
        rule: &'a FieldRule,
    ) -> BoxFuture<'a, Result<String, FillError>> {
        let text = text.to_owned();
        let rule = rule.clone();

        Box::pin(blocking(move || screen::fill(&text, &rule)))
    }
}

/// Runs Accessibility work off the async workers, since each request waits
/// on the app it asks
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, FillError> + Send + 'static,
) -> Result<T, FillError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| FillError::Failed(format!("the Accessibility call failed: {error}")))?
}

#[cfg(test)]
mod tests {
    use objc2_local_authentication::{LAError, LAPolicy};

    use super::{
        PROMPT_GAP, PromptQueue, TouchId, answer_for, can_fallback, hold_until_gone, pick_policy,
    };

    #[test]
    fn only_a_matched_fingerprint_approves() {
        assert_eq!(answer_for(Ok(())), TouchId::Approved);

        let failures = [
            LAError::AuthenticationFailed,
            LAError::UserCancel,
            LAError::UserFallback,
            LAError::SystemCancel,
            LAError::PasscodeNotSet,
            LAError::BiometryNotAvailable,
            LAError::BiometryNotEnrolled,
            LAError::BiometryLockout,
            LAError::AppCancel,
            LAError::InvalidContext,
            LAError::NotInteractive,
            LAError(0),
            LAError(-1000),
        ];
        for error in failures {
            assert_ne!(answer_for(Err(error)), TouchId::Approved, "{error:?}");
        }
    }

    #[test]
    fn policy_prefers_biometrics_then_watch_then_password() {
        // normal case: Touch ID or Apple Watch is available
        let picked = pick_policy(0, |policy| {
            if policy == LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion {
                Ok(())
            } else {
                Err(LAError::BiometryNotAvailable)
            }
        });
        assert_eq!(
            picked,
            Ok((
                0,
                LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion
            ))
        );

        // locked-out Touch ID with a nearby Watch picks Watch without password
        let picked = pick_policy(0, |policy| match policy {
            LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion => {
                Err(LAError::BiometryLockout)
            }
            LAPolicy::DeviceOwnerAuthenticationWithCompanion => Ok(()),
            _ => Err(LAError::BiometryNotAvailable),
        });
        assert_eq!(
            picked,
            Ok((1, LAPolicy::DeviceOwnerAuthenticationWithCompanion))
        );

        // locked-out Touch ID with no Watch falls back to macOS password
        let picked = pick_policy(0, |policy| match policy {
            LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion => {
                Err(LAError::BiometryLockout)
            }
            LAPolicy::DeviceOwnerAuthenticationWithCompanion => Err(LAError::CompanionNotAvailable),
            LAPolicy::DeviceOwnerAuthentication => Ok(()),
            _ => Err(LAError::BiometryNotAvailable),
        });
        assert_eq!(picked, Ok((2, LAPolicy::DeviceOwnerAuthentication)));

        // missing or disconnected Touch ID keyboard falls back to macOS password
        for error in [
            LAError::BiometryNotAvailable,
            LAError::BiometryNotEnrolled,
            LAError::BiometryNotPaired,
            LAError::BiometryDisconnected,
        ] {
            let picked = pick_policy(0, |policy| match policy {
                LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion => Err(error),
                LAPolicy::DeviceOwnerAuthenticationWithCompanion => {
                    Err(LAError::CompanionNotAvailable)
                }
                LAPolicy::DeviceOwnerAuthentication => Ok(()),
                _ => Err(error),
            });
            assert_eq!(
                picked,
                Ok((2, LAPolicy::DeviceOwnerAuthentication)),
                "{error:?}"
            );
        }

        // non-interactive session stops without probing password
        let mut probed = Vec::new();
        let picked = pick_policy(0, |policy| {
            probed.push(policy);
            Err(LAError::NotInteractive)
        });
        assert_eq!(picked, Err(LAError::NotInteractive));
        assert_eq!(
            probed,
            vec![LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrCompanion]
        );
    }

    #[test]
    fn fallback_skips_user_and_system_cancellations() {
        assert!(can_fallback(LAError::AuthenticationFailed));
        assert!(can_fallback(LAError::BiometryLockout));
        assert!(can_fallback(LAError::BiometryNotAvailable));
        assert!(can_fallback(LAError::BiometryNotPaired));
        assert!(can_fallback(LAError::BiometryDisconnected));
        assert!(can_fallback(LAError::CompanionNotAvailable));

        assert!(!can_fallback(LAError::UserCancel));
        assert!(!can_fallback(LAError::UserFallback));
        assert!(!can_fallback(LAError::SystemCancel));
        assert!(!can_fallback(LAError::AppCancel));
        assert!(!can_fallback(LAError::NotInteractive));
        assert!(!can_fallback(LAError::PasscodeNotSet));
    }

    #[tokio::test]
    async fn the_next_prompt_waits_a_gap_even_after_a_cancelled_one() {
        let queue = PromptQueue::default();

        // a turn dropped mid-await, as when a request is denied elsewhere
        let cancelled = tokio::time::timeout(std::time::Duration::from_millis(10), async {
            let _turn = queue.turn().await;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(cancelled.is_err());

        let started = std::time::Instant::now();
        let _next = queue.turn().await;
        assert!(started.elapsed() >= PROMPT_GAP - std::time::Duration::from_millis(50));
    }

    #[tokio::test]
    async fn the_next_prompt_waits_for_an_abandoned_one_to_leave_the_screen() {
        let queue = PromptQueue::default();
        let (left, gone) = tokio::sync::oneshot::channel::<()>();

        // the prompt's request went away; the system has not yet said the
        // prompt is gone
        hold_until_gone(queue.turn().await, gone);

        // well past the gap that would otherwise have let it start
        let early = tokio::time::timeout(
            PROMPT_GAP + std::time::Duration::from_millis(300),
            queue.turn(),
        )
        .await;
        assert!(early.is_err(), "the next prompt started over a stale one");

        assert!(left.send(()).is_ok(), "the wait ended early");
        let next =
            tokio::time::timeout(PROMPT_GAP + std::time::Duration::from_secs(1), queue.turn())
                .await;
        assert!(next.is_ok(), "the next prompt never got its turn");
    }
}
