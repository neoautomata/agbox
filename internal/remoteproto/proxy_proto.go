package remoteproto

// ProxyBridgeMessage carries control and review messages over proxy.sock
// between the host proxy daemon and the unified interactive reviewer.
type ProxyBridgeMessage struct {
	Op               string                        `json:"op"`
	ReqID            string                        `json:"req_id,omitempty"`
	Ask              *ProxyAskPayload              `json:"ask,omitempty"`
	Decision         *ProxyDecisionPayload         `json:"decision,omitempty"`
	PrivateIPConfirm *ProxyPrivateIPConfirmPayload `json:"private_ip_confirm,omitempty"`
	ResponseReview   *ProxyResponseReviewPayload   `json:"response_review,omitempty"`
	ResponseDecision *ProxyResponseDecisionPayload `json:"response_decision,omitempty"`
	SessionRule      *ProxySessionRulePayload      `json:"session_rule,omitempty"`
	Status           *ProxyStatus                  `json:"status,omitempty"`
	Error            string                        `json:"error,omitempty"`
}

// ProxyStatus describes the live state of one sandbox's HTTP/HTTPS proxy bridge.
type ProxyStatus struct {
	Attached       bool   `json:"attached"`
	PolicyPath     string `json:"policy_path,omitempty"`
	PolicyHashHex  string `json:"policy_hash_hex,omitempty"`
	PolicyDenyAll  bool   `json:"policy_deny_all,omitempty"`
	PolicyRuleCnt  int    `json:"policy_rule_count,omitempty"`
	NetMode        string `json:"net_mode,omitempty"`
	Pending        int    `json:"pending"`
	ActiveStreams  int    `json:"active_streams"`
	SessionAllows  int    `json:"session_allows"`
	SessionDenies  int    `json:"session_denies"`
	PolicyWarnings int    `json:"policy_warnings,omitempty"`
	Locked         bool   `json:"locked,omitempty"`
	CredSwapCount  int    `json:"cred_swap_count,omitempty"`
}

// ProxyAskPayload carries one HTTP or HTTPS request awaiting operator review.
// It contains no resolved IP addresses because DNS lookup happens only after approval.
type ProxyAskPayload struct {
	ReqID           string              `json:"req_id"`
	Scheme          string              `json:"scheme"`
	Method          string              `json:"method"`
	Host            string              `json:"host"`
	Port            int                 `json:"port"`
	Path            string              `json:"path"`
	RawQuery        string              `json:"raw_query,omitempty"`
	Headers         map[string][]string `json:"headers,omitempty"`
	BodySize        int                 `json:"body_size,omitempty"`
	BodyPreviewB64  string              `json:"body_preview_b64,omitempty"`
	BodyTruncated   bool                `json:"body_truncated,omitempty"`
	MatchedRuleID   string              `json:"matched_rule_id,omitempty"`
	MatchedReason   string              `json:"matched_reason,omitempty"`
	ExplicitAskRule bool                `json:"explicit_ask_rule,omitempty"`
	ReviewRequired  bool                `json:"review_required,omitempty"`
	PolicyPath      string              `json:"policy_path,omitempty"`
	PolicyHashHex   string              `json:"policy_hash_hex,omitempty"`
}

// ProxyDecisionPayload carries the operator's Phase 1 decision for a proxy request.
type ProxyDecisionPayload struct {
	ReqID          string `json:"req_id"`
	Allow          bool   `json:"allow"`
	ReviewResponse bool   `json:"review_response,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// ProxyPrivateIPConfirmPayload asks the operator to confirm dialing a resolved private or loopback IP.
type ProxyPrivateIPConfirmPayload struct {
	ReqID      string `json:"req_id"`
	Scheme     string `json:"scheme"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Path       string `json:"path"`
	ResolvedIP string `json:"resolved_ip"`
	IPClass    string `json:"ip_class"`
}

// ProxyResponseReviewPayload carries a buffered upstream HTTP response for Phase 2 review.
type ProxyResponseReviewPayload struct {
	ReqID           string              `json:"req_id"`
	Scheme          string              `json:"scheme"`
	Method          string              `json:"method"`
	Host            string              `json:"host"`
	Port            int                 `json:"port"`
	Path            string              `json:"path"`
	StatusCode      int                 `json:"status_code"`
	Status          string              `json:"status"`
	ContentType     string              `json:"content_type,omitempty"`
	Headers         map[string][]string `json:"headers,omitempty"`
	BodyB64         string              `json:"body_b64,omitempty"`
	BodySize        int                 `json:"body_size,omitempty"`
	RedactedCount   int                 `json:"redacted_count,omitempty"`
	IsSSE           bool                `json:"is_sse,omitempty"`
	DurationMS      int64               `json:"duration_ms,omitempty"`
	RedirectTarget  string              `json:"redirect_target,omitempty"`
	OriginalEncoded bool                `json:"original_encoded,omitempty"`
}

// ProxyResponseDecisionPayload carries the operator's Phase 2 decision for a proxy response.
type ProxyResponseDecisionPayload struct {
	ReqID             string `json:"req_id"`
	Approve           bool   `json:"approve"`
	StreamWithoutBuff bool   `json:"stream_without_buffering,omitempty"`
	EditedBodyB64     string `json:"edited_body_b64,omitempty"`
	BodyEdited        bool   `json:"body_edited,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

// ProxySessionRulePayload adds or clears an in-memory session rule on the host proxy daemon.
type ProxySessionRulePayload struct {
	Action     string `json:"action"` // "allow", "deny", "clear"
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Method     string `json:"method,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	AllowIP    string `json:"allow_ip,omitempty"`
}
