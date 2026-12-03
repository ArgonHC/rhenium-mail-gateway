package store

// Row types. Timestamps are Unix milliseconds; pointers are nullable columns.

// Instance is the singleton installation row.
type Instance struct {
	ID               int64  `db:"id"`
	InstanceID       string `db:"instance_id"`
	CreatedAt        int64  `db:"created_at"`
	SetupCompletedAt *int64 `db:"setup_completed_at"`
}

// Secret is a sealed value.
type Secret struct {
	ID         string `db:"id"`
	Purpose    string `db:"purpose"`
	KeyID      string `db:"key_id"`
	Nonce      []byte `db:"nonce"`
	Ciphertext []byte `db:"ciphertext"`
	CreatedAt  int64  `db:"created_at"`
	RotatedAt  *int64 `db:"rotated_at"`
}

// AdminUser is a web UI account.
type AdminUser struct {
	ID                 int64   `db:"id"`
	Username           string  `db:"username"`
	DisplayName        string  `db:"display_name"`
	Role               string  `db:"role"`
	PasswordHash       string  `db:"password_hash"`
	PasswordChangedAt  int64   `db:"password_changed_at"`
	MustChangePassword bool    `db:"must_change_password"`
	TOTPSecretID       *string `db:"totp_secret_id"`
	TOTPEnabledAt      *int64  `db:"totp_enabled_at"`
	TOTPLastStep       *int64  `db:"totp_last_step"`
	FailedLogins       int64   `db:"failed_logins"`
	LockedUntil        *int64  `db:"locked_until"`
	LastLoginAt        *int64  `db:"last_login_at"`
	LastLoginIP        *string `db:"last_login_ip"`
	Theme              string  `db:"theme"`
	DisabledAt         *int64  `db:"disabled_at"`
	CreatedAt          int64   `db:"created_at"`
	UpdatedAt          int64   `db:"updated_at"`
}

// RecoveryCode is a single-use TOTP recovery code.
type RecoveryCode struct {
	ID        int64  `db:"id"`
	UserID    int64  `db:"user_id"`
	CodeHash  []byte `db:"code_hash"`
	CreatedAt int64  `db:"created_at"`
	UsedAt    *int64 `db:"used_at"`
}

// Session is an administrator session.
type Session struct {
	IDHash            []byte `db:"id_hash"`
	UserID            int64  `db:"user_id"`
	CSRFHash          []byte `db:"csrf_hash"`
	MFASatisfied      bool   `db:"mfa_satisfied"`
	StepUpUntil       *int64 `db:"step_up_until"`
	CreatedAt         int64  `db:"created_at"`
	LastSeenAt        int64  `db:"last_seen_at"`
	IdleExpiresAt     int64  `db:"idle_expires_at"`
	AbsoluteExpiresAt int64  `db:"absolute_expires_at"`
	RemoteIP          string `db:"remote_ip"`
	UserAgent         string `db:"user_agent"`
}

// APIToken is a bearer token for automation.
type APIToken struct {
	ID         int64   `db:"id"`
	Name       string  `db:"name"`
	Prefix     string  `db:"prefix"`
	TokenHash  []byte  `db:"token_hash"`
	Scopes     string  `db:"scopes"`
	CreatedBy  *int64  `db:"created_by"`
	CreatedAt  int64   `db:"created_at"`
	ExpiresAt  *int64  `db:"expires_at"`
	LastUsedAt *int64  `db:"last_used_at"`
	LastUsedIP *string `db:"last_used_ip"`
	RevokedAt  *int64  `db:"revoked_at"`
}

// RelayClient is an internal system allowed to submit mail.
type RelayClient struct {
	ID                   int64   `db:"id"`
	Name                 string  `db:"name"`
	Description          string  `db:"description"`
	Enabled              bool    `db:"enabled"`
	AuthMode             string  `db:"auth_mode"`
	SMTPUsername         *string `db:"smtp_username"`
	SMTPPasswordHash     *string `db:"smtp_password_hash"`
	CredentialsRotatedAt *int64  `db:"credentials_rotated_at"`
	TLSPolicy            string  `db:"tls_policy"`
	DeliveryMode         string  `db:"delivery_mode"`
	RewriteEnvelopeMode  string  `db:"rewrite_envelope_mode"`
	RewriteEnvelopeFrom  *string `db:"rewrite_envelope_from"`
	RewriteHeaderMode    string  `db:"rewrite_header_mode"`
	RewriteHeaderFrom    *string `db:"rewrite_header_from"`
	RewriteDisplayName   *string `db:"rewrite_display_name"`
	PreserveReplyTo      bool    `db:"preserve_reply_to"`
	MaxMessageBytes      *int64  `db:"max_message_bytes"`
	MaxRecipients        *int64  `db:"max_recipients"`
	RatePerMinute        *int64  `db:"rate_per_minute"`
	RatePerHour          *int64  `db:"rate_per_hour"`
	RatePerDay           *int64  `db:"rate_per_day"`
	DupWindowSeconds     *int64  `db:"dup_window_seconds"`
	DupThreshold         *int64  `db:"dup_threshold"`
	DupAction            *string `db:"dup_action"`
	BreakerAction        *string `db:"breaker_action"`
	RouteID              *int64  `db:"route_id"`
	CreatedAt            int64   `db:"created_at"`
	UpdatedAt            int64   `db:"updated_at"`

	Networks   []ClientNetwork `db:"-"`
	Senders    []Pattern       `db:"-"`
	Recipients []Pattern       `db:"-"`
}

// ClientNetwork is a source network of a relay client.
type ClientNetwork struct {
	ID       int64  `db:"id"`
	ClientID int64  `db:"client_id"`
	CIDR     string `db:"cidr"`
	Note     string `db:"note"`
}

// Pattern is an allowed sender or recipient pattern.
type Pattern struct {
	ID       int64  `db:"id"`
	ClientID int64  `db:"client_id"`
	Kind     string `db:"kind"`
	Pattern  string `db:"pattern"`
}

// Upstream is a smart host.
type Upstream struct {
	ID               int64   `db:"id"`
	Name             string  `db:"name"`
	Host             string  `db:"host"`
	Port             int64   `db:"port"`
	TLSMode          string  `db:"tls_mode"`
	TLSVerify        bool    `db:"tls_verify"`
	TLSServerName    *string `db:"tls_server_name"`
	TLSCAPEM         *string `db:"tls_ca_pem"`
	TLSPinSHA256     *string `db:"tls_pin_sha256"`
	AuthMechanism    string  `db:"auth_mechanism"`
	AuthUsername     *string `db:"auth_username"`
	AuthSecretID     *string `db:"auth_secret_id"`
	HeloName         *string `db:"helo_name"`
	MaxConnections   int64   `db:"max_connections"`
	RatePerMinute    *int64  `db:"rate_per_minute"`
	RatePerHour      *int64  `db:"rate_per_hour"`
	ConnectTimeoutMS int64   `db:"connect_timeout_ms"`
	CommandTimeoutMS int64   `db:"command_timeout_ms"`
	Enabled          bool    `db:"enabled"`
	CreatedAt        int64   `db:"created_at"`
	UpdatedAt        int64   `db:"updated_at"`
}

// UpstreamHealth is the health state of an upstream.
type UpstreamHealth struct {
	UpstreamID          int64   `db:"upstream_id"`
	State               string  `db:"state"`
	ConsecutiveFailures int64   `db:"consecutive_failures"`
	LastSuccessAt       *int64  `db:"last_success_at"`
	LastFailureAt       *int64  `db:"last_failure_at"`
	LastError           *string `db:"last_error"`
	LastCheckedAt       *int64  `db:"last_checked_at"`
	StateChangedAt      *int64  `db:"state_changed_at"`
}

// Route selects upstreams.
type Route struct {
	ID                  int64   `db:"id"`
	Name                string  `db:"name"`
	Priority            int64   `db:"priority"`
	MatchType           string  `db:"match_type"`
	MatchValue          *string `db:"match_value"`
	FailoverOnPermanent bool    `db:"failover_on_permanent"`
	Enabled             bool    `db:"enabled"`
	CreatedAt           int64   `db:"created_at"`
	UpdatedAt           int64   `db:"updated_at"`

	Targets []int64 `db:"-"` // upstream IDs in order
}

// DKIMKey is a signing key.
type DKIMKey struct {
	ID                 int64  `db:"id"`
	Domain             string `db:"domain"`
	Selector           string `db:"selector"`
	Algorithm          string `db:"algorithm"`
	PrivateKeySecretID string `db:"private_key_secret_id"`
	PublicKey          string `db:"public_key"`
	Status             string `db:"status"`
	DNSVerifiedAt      *int64 `db:"dns_verified_at"`
	CreatedAt          int64  `db:"created_at"`
	ActivatedAt        *int64 `db:"activated_at"`
	RetiredAt          *int64 `db:"retired_at"`
}

// Message is a queue entry.
type Message struct {
	ID                   string  `db:"id"`
	ClientID             int64   `db:"client_id,zeronull"` // 0 for system messages (alerts)
	State                string  `db:"state"`
	IsSystem             bool    `db:"is_system"`
	PinnedUpstreamID     *int64  `db:"pinned_upstream_id"` // system messages: deliver through this upstream only
	ReceivedAt           int64   `db:"received_at"`
	RemoteIP             string  `db:"remote_ip"`
	TLSVersion           *string `db:"tls_version"`
	EnvelopeFrom         string  `db:"envelope_from"`
	OriginalEnvelopeFrom string  `db:"original_envelope_from"`
	HeaderFrom           *string `db:"header_from"`
	Subject              *string `db:"subject"`
	MessageIDHeader      *string `db:"message_id_header"`
	SizeBytes            int64   `db:"size_bytes"`
	BodySHA256           []byte  `db:"body_sha256"`
	SpoolPath            string  `db:"spool_path"`
	RcptTotal            int64   `db:"rcpt_total"`
	RcptPending          int64   `db:"rcpt_pending"`
	Attempts             int64   `db:"attempts"`
	NextAttemptAt        *int64  `db:"next_attempt_at"`
	ExpiresAt            int64   `db:"expires_at"`
	LeaseOwner           *string `db:"lease_owner"`
	LeaseUntil           *int64  `db:"lease_until"`
	RouteID              *int64  `db:"route_id"`
	LastUpstreamID       *int64  `db:"last_upstream_id"`
	LastSMTPCode         *int64  `db:"last_smtp_code"`
	LastEnhancedCode     *string `db:"last_enhanced_code"`
	LastError            *string `db:"last_error"`
	CreatedAt            int64   `db:"created_at"`
	UpdatedAt            int64   `db:"updated_at"`
	FinalizedAt          *int64  `db:"finalized_at"`
}

// Recipient is a per-recipient delivery state.
type Recipient struct {
	ID               int64   `db:"id"`
	MessageID        string  `db:"message_id"`
	Address          string  `db:"address"`
	Domain           string  `db:"domain"`
	State            string  `db:"state"`
	Attempts         int64   `db:"attempts"`
	UpstreamID       *int64  `db:"upstream_id"`
	LastSMTPCode     *int64  `db:"last_smtp_code"`
	LastEnhancedCode *string `db:"last_enhanced_code"`
	LastResponse     *string `db:"last_response"`
	DeliveredAt      *int64  `db:"delivered_at"`
	UpdatedAt        int64   `db:"updated_at"`
}

// Attempt is one delivery attempt.
type Attempt struct {
	ID           int64   `db:"id"`
	MessageID    string  `db:"message_id"`
	Attempt      int64   `db:"attempt"`
	StartedAt    int64   `db:"started_at"`
	FinishedAt   *int64  `db:"finished_at"`
	RouteID      *int64  `db:"route_id"`
	UpstreamID   *int64  `db:"upstream_id"`
	UpstreamName *string `db:"upstream_name"`
	Outcome      *string `db:"outcome"`
	SMTPCode     *int64  `db:"smtp_code"`
	EnhancedCode *string `db:"enhanced_code"`
	Response     *string `db:"response"`
	TLSVersion   *string `db:"tls_version"`
	TLSCipher    *string `db:"tls_cipher"`
	LatencyMS    *int64  `db:"latency_ms"`
}

// LogEvent is a delivery-log row.
type LogEvent struct {
	ID             int64   `db:"id"`
	TS             int64   `db:"ts"`
	Event          string  `db:"event"`
	MessageID      *string `db:"message_id"`
	ClientID       *int64  `db:"client_id"`
	ClientName     *string `db:"client_name"`
	RemoteIP       *string `db:"remote_ip"`
	Sender         *string `db:"sender"`
	OriginalSender *string `db:"original_sender"`
	Recipient      *string `db:"recipient"`
	Subject        *string `db:"subject"`
	SizeBytes      *int64  `db:"size_bytes"`
	UpstreamID     *int64  `db:"upstream_id"`
	UpstreamName   *string `db:"upstream_name"`
	Attempt        *int64  `db:"attempt"`
	SMTPCode       *int64  `db:"smtp_code"`
	EnhancedCode   *string `db:"enhanced_code"`
	Response       *string `db:"response"`
	LatencyMS      *int64  `db:"latency_ms"`
	TLSVersion     *string `db:"tls_version"`
}

// Breaker is a circuit-breaker row.
type Breaker struct {
	ClientID    int64   `db:"client_id"`
	State       string  `db:"state"`
	Reason      *string `db:"reason"`
	OpenedBy    *string `db:"opened_by"`
	OpenedAt    *int64  `db:"opened_at"`
	ReopenAt    *int64  `db:"reopen_at"`
	HalfOpenAt  *int64  `db:"half_open_at"`
	ClosedAt    *int64  `db:"closed_at"`
	TripCount   int64   `db:"trip_count"`
	LastAlertAt *int64  `db:"last_alert_at"`
	UpdatedAt   int64   `db:"updated_at"`
}

// ProtectionEvent records a protection decision.
type ProtectionEvent struct {
	ID       int64  `db:"id"`
	TS       int64  `db:"ts"`
	ClientID *int64 `db:"client_id"`
	Kind     string `db:"kind"`
	Count    int64  `db:"count"`
	Detail   string `db:"detail"`
}

// AlertChannel is an alert destination.
type AlertChannel struct {
	ID                 int64   `db:"id"`
	Name               string  `db:"name"`
	Kind               string  `db:"kind"`
	EmailRecipients    *string `db:"email_recipients"`
	URLSecretID        *string `db:"url_secret_id"`
	URLDisplay         *string `db:"url_display"`
	SigningSecretID    *string `db:"signing_secret_id"`
	EmailUpstreamID    *int64  `db:"email_upstream_id"`
	Events             string  `db:"events"`
	MinIntervalSeconds int64   `db:"min_interval_seconds"`
	Enabled            bool    `db:"enabled"`
	CreatedAt          int64   `db:"created_at"`
	UpdatedAt          int64   `db:"updated_at"`
}

// AlertDelivery records an alert notification attempt.
type AlertDelivery struct {
	ID         int64   `db:"id"`
	TS         int64   `db:"ts"`
	ChannelID  int64   `db:"channel_id"`
	EventID    string  `db:"event_id"`
	EventType  string  `db:"event_type"`
	Status     string  `db:"status"`
	HTTPStatus *int64  `db:"http_status"`
	Error      *string `db:"error"`
}

// TLSCertificate is a managed certificate.
type TLSCertificate struct {
	ID                int64  `db:"id"`
	Name              string `db:"name"`
	Source            string `db:"source"`
	Subject           string `db:"subject"`
	SANs              string `db:"sans"`
	Issuer            string `db:"issuer"`
	NotBefore         int64  `db:"not_before"`
	NotAfter          int64  `db:"not_after"`
	FingerprintSHA256 string `db:"fingerprint_sha256"`
	ChainPEM          string `db:"chain_pem"`
	KeySecretID       string `db:"key_secret_id"`
	BindWeb           bool   `db:"bind_web"`
	BindSMTP          bool   `db:"bind_smtp"`
	CreatedAt         int64  `db:"created_at"`
}

// AuditEntry is an audit-log row.
type AuditEntry struct {
	ID         int64   `db:"id"`
	TS         int64   `db:"ts"`
	ActorType  string  `db:"actor_type"`
	ActorID    *int64  `db:"actor_id"`
	ActorName  string  `db:"actor_name"`
	RemoteIP   *string `db:"remote_ip"`
	Action     string  `db:"action"`
	TargetType *string `db:"target_type"`
	TargetID   *string `db:"target_id"`
	Outcome    string  `db:"outcome"`
	Detail     string  `db:"detail"`
	PrevMAC    []byte  `db:"prev_mac"`
	MAC        []byte  `db:"mac"`
}

// Stat is a per-client counter row (stats_minute or stats_hour).
type Stat struct {
	Bucket     int64 `db:"bucket"`
	ClientID   int64 `db:"client_id"`
	Accepted   int64 `db:"accepted"`
	Delivered  int64 `db:"delivered"`
	Deferred   int64 `db:"deferred"`
	Failed     int64 `db:"failed"`
	Rejected   int64 `db:"rejected"`
	Suppressed int64 `db:"suppressed"`
	BytesIn    int64 `db:"bytes_in"`
}

// QueueSample is a sampled queue gauge row.
type QueueSample struct {
	Bucket      int64 `db:"bucket"`
	Queued      int64 `db:"queued"`
	Delivering  int64 `db:"delivering"`
	Deferred    int64 `db:"deferred"`
	Quarantined int64 `db:"quarantined"`
	DLQ         int64 `db:"dlq"`
	OldestAgeS  int64 `db:"oldest_age_s"`
	SpoolBytes  int64 `db:"spool_bytes"`
}

// UpdateStatus is the last release-check result.
type UpdateStatus struct {
	ID             int64   `db:"id"`
	CheckedAt      *int64  `db:"checked_at"`
	CurrentVersion string  `db:"current_version"`
	LatestVersion  *string `db:"latest_version"`
	ReleaseURL     *string `db:"release_url"`
	PublishedAt    *int64  `db:"published_at"`
	ETag           *string `db:"etag"`
	LastError      *string `db:"last_error"`
}
