// FILE: TurnComposerRuntimeActions.swift
// Purpose: Centralizes the composer runtime selection callbacks shared across nested views.
// Layer: View Helper
// Exports: TurnComposerRuntimeActions
// Depends on: CodexService, CodexServiceTier

import Foundation

struct TurnComposerRuntimeActions {
    let selectModel: (String) -> Void
    let selectAutomaticReasoning: () -> Void
    let selectReasoning: (String) -> Void
    let selectServiceTier: (CodexServiceTier?) -> Void

    static func resolve(codex: CodexService) -> TurnComposerRuntimeActions {
        let bridgeReadOnly = codex.bridgeControlSnapshot != nil && !codex.isWriterClient
        return TurnComposerRuntimeActions(
            selectModel: { model in
                guard !bridgeReadOnly else { return }
                codex.setSelectedModelId(model)
            },
            selectAutomaticReasoning: {
                guard !bridgeReadOnly else { return }
                codex.setSelectedReasoningEffort(nil)
            },
            selectReasoning: { effort in
                guard !bridgeReadOnly else { return }
                codex.setSelectedReasoningEffort(effort)
            },
            selectServiceTier: { tier in
                guard !bridgeReadOnly else { return }
                codex.setSelectedServiceTier(tier)
            }
        )
    }
}
