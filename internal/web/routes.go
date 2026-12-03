package web

import (
	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
)

const (
	pView      = auth.PermView
	pOperate   = auth.PermOperate
	pConfigure = auth.PermConfigure
	pAdmin     = auth.PermAdmin
	pAudit     = auth.PermAudit
)

func (s *Server) routes() {
	h := s.handle
	// health and metrics
	s.mux.HandleFunc("GET /livez", s.livez)
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /metrics", s.metrics)

	// setup and session
	h("GET /api/v1/setup", s.getSetup, public())
	h("POST /api/v1/setup", s.postSetup, public())
	h("POST /api/v1/auth/login", s.login, public())
	h("POST /api/v1/auth/mfa", s.mfa, public())
	h("POST /api/v1/auth/logout", s.logout, preAuth(), sessionOnly())
	h("GET /api/v1/auth/session", s.session, preAuth(), sessionOnly())
	h("POST /api/v1/auth/step-up", s.stepUp, preAuth(), sessionOnly())
	h("POST /api/v1/auth/password", s.changePassword, preAuth(), sessionOnly())
	h("POST /api/v1/auth/totp/enroll", s.totpEnroll, preAuth(), sessionOnly(), audit("auth.totp.enroll"))
	h("POST /api/v1/auth/totp/confirm", s.totpConfirm, preAuth(), sessionOnly())
	h("DELETE /api/v1/auth/totp", s.totpDisable, sessionOnly(), stepUp())
	h("GET /api/v1/auth/sessions", s.mySessions, sessionOnly())
	h("DELETE /api/v1/auth/sessions/{id}", s.revokeMySession, sessionOnly(), audit("auth.session.revoke"))
	h("PUT /api/v1/auth/preferences", s.preferences, preAuth(), sessionOnly())

	// dashboard and stream
	h("GET /api/v1/dashboard/summary", s.dashboardSummary)
	h("GET /api/v1/dashboard/series", s.dashboardSeries)
	h("GET /api/v1/stream", s.stream)

	// delivery logs
	h("GET /api/v1/delivery-logs", s.listLogs)
	h("GET /api/v1/delivery-logs/export", s.exportLogs, perm(pOperate))
	h("GET /api/v1/delivery-logs/{id}", s.getLog)

	// queue
	h("GET /api/v1/queue", s.listQueue)
	h("GET /api/v1/queue/stats", s.queueStats)
	h("POST /api/v1/queue/bulk", s.queueBulk, perm(pOperate), audit("queue.bulk"))
	h("GET /api/v1/queue/{id}", s.getMessage)
	h("GET /api/v1/queue/{id}/headers", s.messageHeaders, perm(pOperate))
	h("GET /api/v1/queue/{id}/body", s.messageBody, perm(pOperate), stepUp(), audit("queue.body.view"))
	h("POST /api/v1/queue/{id}/retry", s.queueAction("retry"), perm(pOperate), audit("queue.retry"))
	h("POST /api/v1/queue/{id}/release", s.queueAction("release"), perm(pOperate), audit("queue.release"))
	h("DELETE /api/v1/queue/{id}", s.queueAction("purge"), perm(pOperate), audit("queue.purge"))

	// relay clients
	h("GET /api/v1/clients", s.listClients)
	h("POST /api/v1/clients", s.createClient, perm(pConfigure), audit("client.create"))
	h("GET /api/v1/clients/{id}", s.getClient)
	h("PATCH /api/v1/clients/{id}", s.updateClient, perm(pConfigure), audit("client.update"))
	h("DELETE /api/v1/clients/{id}", s.deleteClient, perm(pConfigure), audit("client.delete"))
	h("POST /api/v1/clients/{id}/credentials/rotate", s.rotateClient, perm(pConfigure), stepUp(), audit("client.credentials.rotate"))
	h("POST /api/v1/clients/{id}/test-auth", s.testClientAuth, perm(pConfigure), audit("client.test_auth"))
	h("GET /api/v1/clients/{id}/stats", s.clientStats)

	// upstreams and routes
	h("GET /api/v1/upstreams", s.listUpstreams)
	h("POST /api/v1/upstreams", s.createUpstream, perm(pConfigure), audit("upstream.create"))
	h("GET /api/v1/upstreams/{id}", s.getUpstream)
	h("PATCH /api/v1/upstreams/{id}", s.updateUpstream, perm(pConfigure), audit("upstream.update"))
	h("DELETE /api/v1/upstreams/{id}", s.deleteUpstream, perm(pConfigure), audit("upstream.delete"))
	h("POST /api/v1/upstreams/{id}/test", s.testUpstream, perm(pConfigure), audit("upstream.test"))
	h("GET /api/v1/routes", s.listRoutes)
	h("POST /api/v1/routes", s.createRoute, perm(pConfigure), audit("route.create"))
	h("POST /api/v1/routes/resolve", s.resolveRoute)
	h("GET /api/v1/routes/{id}", s.getRoute)
	h("PATCH /api/v1/routes/{id}", s.updateRoute, perm(pConfigure), audit("route.update"))
	h("DELETE /api/v1/routes/{id}", s.deleteRoute, perm(pConfigure), audit("route.delete"))

	// DKIM
	h("GET /api/v1/dkim-keys", s.listDKIM)
	h("POST /api/v1/dkim-keys", s.createDKIM, perm(pConfigure), stepUp(), audit("dkim.create"))
	h("POST /api/v1/dkim-keys/import", s.importDKIM, perm(pConfigure), stepUp(), audit("dkim.import"))
	h("GET /api/v1/dkim-keys/{id}", s.getDKIM)
	h("POST /api/v1/dkim-keys/{id}/verify-dns", s.verifyDKIM, perm(pConfigure), audit("dkim.verify_dns"))
	h("POST /api/v1/dkim-keys/{id}/activate", s.dkimStatus("active"), perm(pConfigure), audit("dkim.activate"))
	h("POST /api/v1/dkim-keys/{id}/retire", s.dkimStatus("retired"), perm(pConfigure), audit("dkim.retire"))
	h("DELETE /api/v1/dkim-keys/{id}", s.deleteDKIM, perm(pConfigure), stepUp(), audit("dkim.delete"))

	// protection
	h("GET /api/v1/protection/defaults", s.getProtection)
	h("PUT /api/v1/protection/defaults", s.putProtection, perm(pConfigure), audit("protection.defaults.update"))
	h("GET /api/v1/protection/breakers", s.listBreakers)
	h("POST /api/v1/protection/breakers/{client_id}/reset", s.resetBreaker, perm(pOperate), audit("protection.breaker.reset"))
	h("POST /api/v1/protection/breakers/{client_id}/open", s.openBreaker, perm(pOperate), audit("protection.breaker.open"))
	h("GET /api/v1/protection/events", s.protectionEvents)

	// alerts
	h("GET /api/v1/alert-channels", s.listChannels)
	h("POST /api/v1/alert-channels", s.createChannel, perm(pConfigure), audit("alert_channel.create"))
	h("PATCH /api/v1/alert-channels/{id}", s.updateChannel, perm(pConfigure), audit("alert_channel.update"))
	h("DELETE /api/v1/alert-channels/{id}", s.deleteChannel, perm(pConfigure), audit("alert_channel.delete"))
	h("POST /api/v1/alert-channels/{id}/test", s.testChannel, perm(pConfigure), audit("alert_channel.test"))
	h("GET /api/v1/alert-channels/{id}/deliveries", s.channelDeliveries)

	// users, tokens, security settings, audit, TLS
	h("GET /api/v1/users", s.listUsers, perm(pAdmin), sessionOnly())
	h("POST /api/v1/users", s.createUser, perm(pAdmin), sessionOnly(), stepUp(), audit("user.create"))
	h("GET /api/v1/users/{id}", s.getUser, perm(pAdmin), sessionOnly())
	h("PATCH /api/v1/users/{id}", s.updateUser, perm(pAdmin), sessionOnly(), stepUp(), audit("user.update"))
	h("DELETE /api/v1/users/{id}", s.deleteUser, perm(pAdmin), sessionOnly(), stepUp(), audit("user.delete"))
	h("POST /api/v1/users/{id}/reset-mfa", s.resetUserMFA, perm(pAdmin), sessionOnly(), stepUp(), audit("user.reset_mfa"))
	h("POST /api/v1/users/{id}/reset-password", s.resetUserPassword, perm(pAdmin), sessionOnly(), stepUp(), audit("user.reset_password"))
	h("POST /api/v1/users/{id}/revoke-sessions", s.revokeUserSessions, perm(pAdmin), sessionOnly(), audit("user.revoke_sessions"))
	h("GET /api/v1/tokens", s.listTokens, perm(pAdmin), sessionOnly())
	h("POST /api/v1/tokens", s.createToken, perm(pAdmin), sessionOnly(), stepUp(), audit("token.create"))
	h("DELETE /api/v1/tokens/{id}", s.revokeToken, perm(pAdmin), sessionOnly(), audit("token.revoke"))
	h("GET /api/v1/security/settings", s.getSecurity, perm(pAdmin), sessionOnly())
	h("PUT /api/v1/security/settings", s.putSecurity, perm(pAdmin), sessionOnly(), stepUp(), audit("security.settings.update"))
	h("GET /api/v1/audit", s.listAudit, perm(pAudit))
	h("GET /api/v1/audit/verify", s.verifyAudit, perm(pAudit))
	h("GET /api/v1/audit/export", s.exportAudit, perm(pAudit), stepUp())
	h("GET /api/v1/tls/certificates", s.listCerts)
	h("POST /api/v1/tls/certificates", s.uploadCert, perm(pAdmin), sessionOnly(), stepUp(), audit("tls.certificate.upload"))
	h("PATCH /api/v1/tls/certificates/{id}", s.bindCert, perm(pAdmin), sessionOnly(), audit("tls.certificate.bind"))
	h("DELETE /api/v1/tls/certificates/{id}", s.deleteCert, perm(pAdmin), sessionOnly(), audit("tls.certificate.delete"))
	h("GET /api/v1/tls/acme", s.acmeStatus)
	h("POST /api/v1/tls/acme/renew", s.acmeRenew, perm(pAdmin), sessionOnly(), audit("tls.acme.renew"))

	// system
	h("GET /api/v1/system/info", s.systemInfo)
	h("GET /api/v1/system/settings", s.getSystemSettings)
	h("PUT /api/v1/system/settings", s.putSystemSettings, perm(pAdmin), sessionOnly(), audit("system.settings.update"))
	h("GET /api/v1/system/update", s.updateStatus)
	h("POST /api/v1/system/update/check", s.updateCheck, perm(pAdmin), audit("system.update.check"))
	h("POST /api/v1/system/test-email", s.testEmail, perm(pOperate), audit("system.test_email"))

	// unknown API paths: problem+json instead of the UI
	h("/api/", func(c *Ctx) error { return notFound() }, public())

	// web UI
	s.mux.Handle("/", s.ui())
}
