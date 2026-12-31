//! Per-instance lifecycle state machine.
//!
//! Mirrors the candidate session host state diagram. Installation registers a
//! staged package; validation moves it to disabled by default; an explicit
//! request with authorization loads it; start failure returns to disabled;
//! revoke or disable seals effects before cleanup; unloading one instance
//! never changes another.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Staged,
    Disabled,
    Loading,
    Active,
    Paused,
    Unloaded,
}

impl InstanceState {
    pub fn label(self) -> &'static str {
        match self {
            InstanceState::Staged => "staged",
            InstanceState::Disabled => "disabled",
            InstanceState::Loading => "loading",
            InstanceState::Active => "active",
            InstanceState::Paused => "paused",
            InstanceState::Unloaded => "unloaded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseReason {
    Pause,
    ContinuousOverrun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResumeCheck {
    pub permit_current: bool,
    pub budget_current: bool,
}

impl ResumeCheck {
    pub fn current(permit_current: bool, budget_current: bool) -> Self {
        Self {
            permit_current,
            budget_current,
        }
    }

    pub fn complete(self) -> bool {
        self.permit_current && self.budget_current
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Validated,
    ValidationFailed,
    LoadRequested,
    Loaded,
    LoadFailed,
    Paused(PauseReason),
    Resumed,
    VersionSwitched,
    VersionKept,
    Sealed,
    Unloaded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleStep {
    pub state: InstanceState,
    pub transition: Transition,
    pub effects_sealed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("action {action} is not allowed in state {state:?}")]
pub struct LifecycleError {
    pub state: InstanceState,
    pub action: &'static str,
}

#[derive(Debug, Clone)]
pub struct InstanceLifecycle {
    state: InstanceState,
    effects_sealed: bool,
    pause_reason: Option<PauseReason>,
}

impl InstanceLifecycle {
    pub fn staged() -> Self {
        Self {
            state: InstanceState::Staged,
            effects_sealed: false,
            pause_reason: None,
        }
    }

    pub fn state(&self) -> InstanceState {
        self.state
    }

    pub fn effects_sealed(&self) -> bool {
        self.effects_sealed
    }

    pub fn pause_reason(&self) -> Option<PauseReason> {
        self.pause_reason
    }

    pub fn validate(&mut self, valid: bool) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Staged, "validate")?;
        if valid {
            self.state = InstanceState::Disabled;
            Ok(self.step(Transition::Validated))
        } else {
            self.state = InstanceState::Unloaded;
            Ok(self.step(Transition::ValidationFailed))
        }
    }

    pub fn request_load(&mut self, authorized: bool) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Disabled, "load")?;
        if !authorized {
            return Err(LifecycleError {
                state: self.state,
                action: "load without authorization",
            });
        }
        self.effects_sealed = false;
        self.pause_reason = None;
        self.state = InstanceState::Loading;
        Ok(self.step(Transition::LoadRequested))
    }

    pub fn finish_load(&mut self, ready: bool) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Loading, "finish load")?;
        if ready {
            self.state = InstanceState::Active;
            Ok(self.step(Transition::Loaded))
        } else {
            self.state = InstanceState::Disabled;
            Ok(self.step(Transition::LoadFailed))
        }
    }

    pub fn pause(&mut self, reason: PauseReason) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Active, "pause")?;
        self.state = InstanceState::Paused;
        self.pause_reason = Some(reason);
        Ok(self.step(Transition::Paused(reason)))
    }

    pub fn resume(&mut self, check: ResumeCheck) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Paused, "resume")?;
        if !check.complete() {
            return Err(LifecycleError {
                state: self.state,
                action: "resume without current permit and budget",
            });
        }
        self.state = InstanceState::Active;
        self.pause_reason = None;
        Ok(self.step(Transition::Resumed))
    }

    /// Prevalidated version switch: failure keeps the still-permitted old
    /// version active.
    pub fn switch_version(&mut self, validated: bool) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Active, "switch version")?;
        if validated {
            Ok(self.step(Transition::VersionSwitched))
        } else {
            Ok(self.step(Transition::VersionKept))
        }
    }

    /// Revoke or disable from active or paused: seal effects first, then move
    /// to disabled so cleanup can follow.
    pub fn seal_and_disable(&mut self) -> Result<LifecycleStep, LifecycleError> {
        match self.state {
            InstanceState::Active | InstanceState::Paused => {
                self.effects_sealed = true;
                self.state = InstanceState::Disabled;
                self.pause_reason = None;
                Ok(self.step(Transition::Sealed))
            }
            other => Err(LifecycleError {
                state: other,
                action: "seal and disable",
            }),
        }
    }

    pub fn unload(&mut self) -> Result<LifecycleStep, LifecycleError> {
        self.require(InstanceState::Disabled, "unload")?;
        self.effects_sealed = true;
        self.state = InstanceState::Unloaded;
        Ok(self.step(Transition::Unloaded))
    }

    fn step(&self, transition: Transition) -> LifecycleStep {
        LifecycleStep {
            state: self.state,
            transition,
            effects_sealed: self.effects_sealed,
        }
    }

    fn require(&self, expected: InstanceState, action: &'static str) -> Result<(), LifecycleError> {
        if self.state == expected {
            Ok(())
        } else {
            Err(LifecycleError {
                state: self.state,
                action,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_lifecycle() -> InstanceLifecycle {
        let mut lifecycle = InstanceLifecycle::staged();
        lifecycle.validate(true).expect("valid");
        lifecycle.request_load(true).expect("load");
        lifecycle.finish_load(true).expect("ready");
        assert_eq!(lifecycle.state(), InstanceState::Active);
        lifecycle
    }

    #[test]
    fn staged_package_validates_to_disabled_by_default() {
        let mut lifecycle = InstanceLifecycle::staged();
        assert_eq!(lifecycle.state().label(), "staged");
        let step = lifecycle.validate(true).expect("valid");
        assert_eq!(step.state, InstanceState::Disabled);
        assert_eq!(step.transition, Transition::Validated);
        assert!(!step.effects_sealed);
        assert_eq!(
            lifecycle.validate(true),
            Err(LifecycleError {
                state: InstanceState::Disabled,
                action: "validate"
            })
        );
    }

    #[test]
    fn failed_validation_never_instantiates() {
        let mut lifecycle = InstanceLifecycle::staged();
        let step = lifecycle.validate(false).expect("recorded");
        assert_eq!(step.state, InstanceState::Unloaded);
        assert_eq!(step.transition, Transition::ValidationFailed);
        assert_eq!(
            lifecycle.request_load(true),
            Err(LifecycleError {
                state: InstanceState::Unloaded,
                action: "load"
            })
        );
    }

    #[test]
    fn load_requires_explicit_request_and_authorization() {
        let mut lifecycle = InstanceLifecycle::staged();
        assert_eq!(
            lifecycle.request_load(true),
            Err(LifecycleError {
                state: InstanceState::Staged,
                action: "load"
            })
        );
        lifecycle.validate(true).expect("valid");
        assert_eq!(
            lifecycle.request_load(false),
            Err(LifecycleError {
                state: InstanceState::Disabled,
                action: "load without authorization"
            })
        );
        let step = lifecycle.request_load(true).expect("authorized");
        assert_eq!(step.state, InstanceState::Loading);
        assert_eq!(step.transition, Transition::LoadRequested);
        assert_eq!(
            lifecycle.request_load(true),
            Err(LifecycleError {
                state: InstanceState::Loading,
                action: "load"
            })
        );
    }

    #[test]
    fn loading_becomes_active_or_returns_to_disabled_on_start_failure() {
        let mut lifecycle = InstanceLifecycle::staged();
        lifecycle.validate(true).expect("valid");
        lifecycle.request_load(true).expect("load");
        let step = lifecycle.finish_load(false).expect("start failure");
        assert_eq!(step.state, InstanceState::Disabled);
        assert_eq!(step.transition, Transition::LoadFailed);
        assert_eq!(
            lifecycle.finish_load(true),
            Err(LifecycleError {
                state: InstanceState::Disabled,
                action: "finish load"
            })
        );

        lifecycle.request_load(true).expect("reload");
        let step = lifecycle.finish_load(true).expect("ready");
        assert_eq!(step.state, InstanceState::Active);
        assert_eq!(step.transition, Transition::Loaded);
        assert_eq!(
            lifecycle.finish_load(true),
            Err(LifecycleError {
                state: InstanceState::Active,
                action: "finish load"
            })
        );
    }

    #[test]
    fn active_pauses_and_resumes_only_after_current_permit_and_budget() {
        let mut lifecycle = active_lifecycle();
        let step = lifecycle
            .pause(PauseReason::ContinuousOverrun)
            .expect("overrun");
        assert_eq!(step.state, InstanceState::Paused);
        assert_eq!(
            step.transition,
            Transition::Paused(PauseReason::ContinuousOverrun)
        );
        assert_eq!(
            lifecycle.pause_reason(),
            Some(PauseReason::ContinuousOverrun)
        );
        assert_eq!(
            lifecycle.pause(PauseReason::Pause),
            Err(LifecycleError {
                state: InstanceState::Paused,
                action: "pause"
            })
        );
        assert_eq!(
            lifecycle.resume(ResumeCheck::current(false, true)),
            Err(LifecycleError {
                state: InstanceState::Paused,
                action: "resume without current permit and budget"
            })
        );
        assert_eq!(
            lifecycle.resume(ResumeCheck::current(true, false)),
            Err(LifecycleError {
                state: InstanceState::Paused,
                action: "resume without current permit and budget"
            })
        );
        let step = lifecycle
            .resume(ResumeCheck::current(true, true))
            .expect("resume");
        assert_eq!(step.state, InstanceState::Active);
        assert_eq!(step.transition, Transition::Resumed);
        assert_eq!(lifecycle.pause_reason(), None);
        assert_eq!(
            lifecycle.resume(ResumeCheck::current(true, true)),
            Err(LifecycleError {
                state: InstanceState::Active,
                action: "resume"
            })
        );
    }

    #[test]
    fn version_switch_keeps_old_version_when_prevalidation_fails() {
        let mut lifecycle = active_lifecycle();
        let step = lifecycle.switch_version(true).expect("switched");
        assert_eq!(step.state, InstanceState::Active);
        assert_eq!(step.transition, Transition::VersionSwitched);
        let step = lifecycle.switch_version(false).expect("kept");
        assert_eq!(step.state, InstanceState::Active);
        assert_eq!(step.transition, Transition::VersionKept);

        let mut disabled = InstanceLifecycle::staged();
        disabled.validate(true).expect("valid");
        assert_eq!(
            disabled.switch_version(true),
            Err(LifecycleError {
                state: InstanceState::Disabled,
                action: "switch version"
            })
        );
    }

    #[test]
    fn disable_seals_effects_before_cleanup_and_unload_is_isolated() {
        let mut lifecycle = active_lifecycle();
        let step = lifecycle.seal_and_disable().expect("sealed");
        assert_eq!(step.state, InstanceState::Disabled);
        assert_eq!(step.transition, Transition::Sealed);
        assert!(step.effects_sealed);
        assert!(lifecycle.effects_sealed());
        assert_eq!(
            lifecycle.seal_and_disable(),
            Err(LifecycleError {
                state: InstanceState::Disabled,
                action: "seal and disable"
            })
        );
        let step = lifecycle.unload().expect("unloaded");
        assert_eq!(step.state, InstanceState::Unloaded);
        assert_eq!(step.transition, Transition::Unloaded);
        assert!(step.effects_sealed);
        assert_eq!(
            lifecycle.unload(),
            Err(LifecycleError {
                state: InstanceState::Unloaded,
                action: "unload"
            })
        );

        let mut paused = active_lifecycle();
        paused.pause(PauseReason::Pause).expect("pause");
        let step = paused.seal_and_disable().expect("paused instance seals");
        assert!(step.effects_sealed);
        assert_eq!(paused.pause_reason(), None);
    }
}
