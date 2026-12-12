//! LAT-02: human-approval flow for `RequireApproval` decisions.
//!
//! The lattice itself lives in `latticelatch` (single-sourced, ECO-01
//! style); this module is selektron's explicit hook surface over it. An
//! integrator composes rule outcomes into a [`LatticeEvaluation`]; when
//! the result is `RequireApproval`, [`resolve`] generates an
//! [`ApprovalRequest`] to the integrator's [`ApprovalHook`] and only a
//! recorded affirmative answer turns it into `Allow`. A negative answer,
//! no answer, or no hook is `Deny` (fail-closed), and approval can never
//! override a lattice `Deny`.
//!
//! MCP elicitation is deliberately not implemented: no elicitation
//! surface exists in this codebase or its local protocol docs, so
//! inventing wire behavior would be unverifiable. An MCP host that
//! supports elicitation can implement [`ApprovalHook`] over it. The CLI
//! likewise has no approval prompt yet — selektron's own policy engine
//! emits only Allow/Deny, so there is no `RequireApproval` source in the
//! CLI to prompt for; this hook is for embedders composing lattice
//! outcomes alongside (or ahead of) the policy engine.

pub use latticelatch::{
    ApprovalHook, ApprovalRecord, ApprovalRequest, ApprovalResponse, Decision as LatticeDecision,
    Evaluation as LatticeEvaluation, ResolvedDecision, RuleOutcome, Violation,
};

/// Resolve a lattice evaluation through an approval hook (LAT-02).
/// See [`LatticeEvaluation::resolve_with_approval`] for the contract.
#[must_use]
pub fn resolve<H: ApprovalHook + ?Sized>(
    evaluation: &LatticeEvaluation,
    hook: &H,
) -> ResolvedDecision {
    evaluation.resolve_with_approval(hook)
}

/// Resolve with no approval channel: `RequireApproval` is `Deny`
/// (fail-closed, LAT-02).
#[must_use]
pub fn resolve_without_approval(evaluation: &LatticeEvaluation) -> ResolvedDecision {
    evaluation.resolve_without_approval()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(ApprovalResponse);
    impl ApprovalHook for Fixed {
        fn request_approval(&self, _request: &ApprovalRequest) -> ApprovalResponse {
            self.0.clone()
        }
    }

    #[test]
    fn lat02_selektron_hook_surface_is_fail_closed() {
        let eval = LatticeEvaluation::from_outcomes([
            RuleOutcome::allow("net.public_ip"),
            RuleOutcome::require_approval("tool.write_file", "writes to workspace"),
        ]);
        assert_eq!(eval.decision(), LatticeDecision::RequireApproval);

        let approved = resolve(
            &eval,
            &Fixed(ApprovalResponse::Approved {
                approver: "operator:joao".to_string(),
            }),
        );
        assert_eq!(approved.decision(), LatticeDecision::Allow);
        assert_eq!(
            approved.approval().map(|r| r.approver.as_str()),
            Some("operator:joao")
        );

        for answer in [ApprovalResponse::Denied, ApprovalResponse::NoResponse] {
            assert_eq!(
                resolve(&eval, &Fixed(answer)).decision(),
                LatticeDecision::Deny
            );
        }
        assert_eq!(
            resolve_without_approval(&eval).decision(),
            LatticeDecision::Deny
        );
    }
}
