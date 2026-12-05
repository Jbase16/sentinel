"""Passive behavioral-analysis primitives.

Gate C lives in :mod:`core.behavior.active` and is deliberately not imported here,
so importing the passive shadow observer does not load an execution surface. The
controlled compiled runtime follows the same rule and requires an explicit import
from :mod:`core.behavior.runtime`; its durable admission coordinator likewise requires
an explicit import from :mod:`core.behavior.admission`. The transport-free execution
manifest compiler is also explicit-only through :mod:`core.behavior.manifest`.
The passive lifecycle miner similarly requires :mod:`core.behavior.lifecycle`.
The owned-experiment factory remains explicit-only through :mod:`core.behavior.factory`.
Latent client affordance mining remains explicit-only through
:mod:`core.behavior.affordances`.
The security-obligation graph remains explicit-only through
:mod:`core.behavior.obligations`.
Evidence-referenced fixed-point closure remains explicit-only through
:mod:`core.behavior.closure`.
Receipt-to-disposition feedback remains explicit-only through
:mod:`core.behavior.feedback`.
The one-step obligation resolver remains explicit-only through
:mod:`core.behavior.resolver`.
The fresh-owned boundary coordinator remains explicit-only through
:mod:`core.behavior.boundary`.
The bounded continuation controller remains explicit-only through
:mod:`core.behavior.continuation`.
Generalized state-machine legality mining remains analysis-only through
:mod:`core.behavior.state_machine`.
Minimized prerequisite-omission compilation remains analysis-only and explicit-only
through :mod:`core.behavior.omission`.
Fresh-state omission execution and durable admission remain default-off and
explicit-only through :mod:`core.behavior.omission_boundary`.
Known-valid wrong-object capability confirmation remains separately gated and
explicit-only through :mod:`core.behavior.omission_confirmation`.
Passive DOM interaction-intent cataloging remains analysis-only and explicit-only
through :mod:`core.behavior.interactions`.
Obligation-directed interaction admission remains analysis-only and explicit-only
through :mod:`core.behavior.interaction_admission`.
Controlled interaction read acquisition remains default-off and explicit-only
through :mod:`core.behavior.interaction_boundary`.
Content-addressed browser state and transition evaluation remains analysis-only and
explicit-only through :mod:`core.behavior.interaction_state`.
Receipt-bound inert destination observation remains default-off and explicit-only
through :mod:`core.behavior.interaction_render`.
Receipt-chained second safe-read execution remains separately default-off and
explicit-only through :mod:`core.behavior.interaction_second_transition`.
Bounded adaptive safe-read execution remains separately default-off and explicit-only
through :mod:`core.behavior.interaction_adaptive`.
Adaptive-chain to proof-plan binding remains transport-free and can only follow
explicitly enabled adaptive acquisition through :mod:`core.behavior.adaptive_proof`.
Payout-goal and proof-topology selection remains passive and explicit-only through
:mod:`core.behavior.payout_goals`; importing :mod:`core.behavior` does not expose it.
Unified target-semantic reconstruction remains passive and explicit-only through
:mod:`core.behavior.semantic_catalog`; importing :mod:`core.behavior` does not expose it.
Generalized ownership-locator evidence remains passive and explicit-only through
:mod:`core.behavior.ownership_locators`; importing :mod:`core.behavior` does not expose it.
Generalized ownership experiment binding and passive admission remain explicit-only
through :mod:`core.behavior.ownership_experiment`; importing :mod:`core.behavior` does
not expose them or create a runtime claim.
Locator-aware request ownership verification remains a non-authorizing policy primitive
in :mod:`core.safety.ownership_locator`; no generalized proof is attached to a
``CandidateAction`` by importing this package.
Admitted object-authorization execution remains separately default-off and
explicit-only through :mod:`core.behavior.experiment_authorization`.
Generalized locator-bound authorization execution remains separately default-off and
explicit-only through :mod:`core.behavior.experiment_generalized_authorization`.
Admitted prerequisite-omission execution remains separately default-off and
explicit-only through :mod:`core.behavior.experiment_omission`.
Graph-bound prerequisite manifests, request binding, and claim admission remain
explicit-only through their ``prerequisite_*`` modules. Claim-consuming fresh-world
traffic is separately default-off and explicit-only through
:mod:`core.behavior.prerequisite_provisioning`; importing this package cannot send it.
Claim-consuming terminal experiment traffic and target-side cleanup verification are
separately default-off and explicit-only through
:mod:`core.behavior.prerequisite_execution`; importing this package cannot send them.
"""

from .graph import BehaviorGraph, GraphLimits, ObservationResult
from .compiler import (
    ANALYSIS_ONLY_MODE,
    BackwardExploitCompiler,
    BackwardGoal,
    BackwardPlan,
    Capability,
    CapabilityKind,
    CompilerLimits,
    CompilerPolicy,
    OperationCatalogLimits,
    OperationContract,
    OperationSafety,
    high_value_goals,
    operation_contracts_from_records,
)
from .explorer import (
    BehavioralReadExplorer,
    ReadExplorationLimits,
    ReadExplorationResult,
)
from .graphql_catalog import (
    GraphQLCatalogLimits,
    GraphQLResolutionResult,
    PersistedOperationCatalog,
)
from .lineage import (
    ArtifactLineageCandidate,
    EphemeralRehydratedStep,
    LineageBinding,
    LineageLimits,
    LocatorKind,
    OperationObservation,
    PlanRehydrator,
    RehydrationDenied,
    RehydrationRecipe,
    RehydrationStepTemplate,
    ValueLineageLedger,
    ValueLocator,
)
from .models import NormalizedExchange
from .normalize import normalize_exchange
from .proposals import (
    AuthorizationExperimentProposal,
    ProposalBatch,
    ProposalLimits,
    compile_authorization_proposals,
)
from .receipts import BehavioralExecutionReceipt, BehavioralReceiptStore
from .shadow import ShadowBehaviorRegistry

__all__ = [
    "ANALYSIS_ONLY_MODE",
    "ArtifactLineageCandidate",
    "BackwardExploitCompiler",
    "BackwardGoal",
    "BackwardPlan",
    "BehaviorGraph",
    "BehavioralReadExplorer",
    "BehavioralExecutionReceipt",
    "BehavioralReceiptStore",
    "Capability",
    "CapabilityKind",
    "CompilerLimits",
    "CompilerPolicy",
    "EphemeralRehydratedStep",
    "GraphLimits",
    "GraphQLCatalogLimits",
    "GraphQLResolutionResult",
    "LineageBinding",
    "LineageLimits",
    "LocatorKind",
    "NormalizedExchange",
    "ObservationResult",
    "OperationCatalogLimits",
    "OperationContract",
    "OperationObservation",
    "OperationSafety",
    "PlanRehydrator",
    "AuthorizationExperimentProposal",
    "ProposalBatch",
    "ProposalLimits",
    "ReadExplorationLimits",
    "ReadExplorationResult",
    "RehydrationDenied",
    "RehydrationRecipe",
    "RehydrationStepTemplate",
    "PersistedOperationCatalog",
    "ShadowBehaviorRegistry",
    "ValueLineageLedger",
    "ValueLocator",
    "compile_authorization_proposals",
    "high_value_goals",
    "normalize_exchange",
    "operation_contracts_from_records",
]
