package sandbox

// Session lifecycle states. A session is only ever reported CONFINED/RUNNING after the supervisor
// attested the boundary; it is never inferred from a successful process spawn.
const (
	StateCreated         = "CREATED"
	StateValidated       = "VALIDATED"
	StatePreparing       = "PREPARING"
	StateConfined        = "CONFINED"
	StateRunning         = "RUNNING"
	StateTerminating     = "TERMINATING"
	StateCompleted       = "COMPLETED"
	StateFailed          = "FAILED"
	StateCleanupRequired = "CLEANUP_REQUIRED"
)

// Reason codes emitted by the sandbox runtime. Every refusal names exactly why; none of them
// means "downgraded to unconfined".
const (
	ReasonAuthorized          = "SANDBOX_AUTHORIZED"
	ReasonDeniedProfile       = "SANDBOX_DENIED_PROFILE"
	ReasonDeniedPlatform      = "SANDBOX_DENIED_PLATFORM"
	ReasonDeniedExecutable    = "SANDBOX_DENIED_EXECUTABLE"
	ReasonDeniedAudit         = "SANDBOX_DENIED_AUDIT"
	ReasonDeniedProtectedPath = "SANDBOX_DENIED_PROTECTED_PATH"
	ReasonConfinementFailed   = "SANDBOX_CONFINEMENT_FAILED"
	ReasonAttestationFailed   = "SANDBOX_ATTESTATION_FAILED"
	ReasonStarted             = "SANDBOX_STARTED"
	ReasonExited              = "SANDBOX_EXITED"
	ReasonTimedOut            = "SANDBOX_TIMEOUT"
	ReasonCanceled            = "SANDBOX_CANCELED"
	ReasonUnknownOutcome      = "SANDBOX_UNKNOWN_OUTCOME"
	ReasonCleanupIncomplete   = "SANDBOX_CLEANUP_INCOMPLETE"
	ReasonUnsupportedPlatform = "SANDBOX_UNSUPPORTED_PLATFORM"
)
