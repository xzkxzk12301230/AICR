package ai

// Retrieval status is navigation telemetry, never a security conclusion.
type EvidenceRequestStatus struct {
	DiagnosticCode     string               `json:"diagnostic_code,omitempty"`
	EvidenceID         string               `json:"evidence_id,omitempty"`
	SuppliedLines      string               `json:"supplied_lines,omitempty"`
	DeclarationTargets []EvidenceRequest    `json:"declaration_targets,omitempty"`
	SourceScope        *EvidenceSourceScope `json:"source_scope,omitempty"`
	Request            EvidenceRequest      `json:"request"`
	Status             string               `json:"status"` // inventoried, supplied, already_supplied, partial, not_found, ambiguous, external, failed
	Alternatives       []EvidenceRequest    `json:"alternative_targets,omitempty"`
	Targets            []EvidenceRequest    `json:"actual_targets,omitempty"`
	Missing            []string             `json:"missing,omitempty"`
	NextAction         string               `json:"next_action"`
}

type EvidenceSourceScope struct {
	RequestedPath      string `json:"requested_path"`
	UploadedState      string `json:"uploaded_state"`
	Selected           bool   `json:"selected"`
	ExclusionReason    string `json:"exclusion_reason,omitempty"`
	RequestedReadState string `json:"requested_read_state"`
	ReadLimitBytes     int64  `json:"read_limit_bytes"`
}

// Counts describe one host lookup invocation, not independent audit jobs.
type EvidenceLookupBatch struct {
	CacheHit                bool `json:"cache_hit,omitempty"`
	Requested               int  `json:"requested"`
	Processed               int  `json:"processed"`
	Deferred                int  `json:"deferred"`
	SelectedPathRequests    int  `json:"selected_path_requests"`
	UnselectedPathRequests  int  `json:"unselected_path_requests"`
	UnspecifiedPathRequests int  `json:"unspecified_path_requests"`
	DuplicateRequests       int  `json:"duplicate_requests"`
}
