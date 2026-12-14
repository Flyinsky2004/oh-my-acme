package store

import (
	"time"
	"unicode/utf8"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
)

var (
	firstSnapshotUTCSecond = time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).Unix()
	lastSnapshotUTCSecond  = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC).Unix()
)

// cloneStateForRead mirrors the store's JSON clone for the current domain
// types. A false result leaves State to apply the original JSON normalization
// and errors. Every mutable field is copied before changing its contents.
func cloneStateForRead(src *domain.State) (domain.State, bool) {
	dst := *src
	cfg, admin := &dst.Config, &dst.Admin
	if !validSnapshotText(cfg.WebListen, cfg.AgentControlListen, cfg.DefaultACMEID,
		cfg.ACMEAccountEmail, string(cfg.DefaultKeyType), cfg.RenewCheckInterval, cfg.ServerHost, cfg.TelegramToken,
		admin.Username, admin.PasswordHash, admin.SetupToken, admin.TwoFactor.Secret, admin.TwoFactor.EncryptedSecret) ||
		!normalizeSnapshotTimes(&cfg.CreatedAt, &admin.SetupTokenExpiresAt, &admin.CreatedAt) {
		return domain.State{}, false
	}
	var ok bool
	if admin.TwoFactor.RecoveryHashes, ok = cloneSnapshotSlice(src.Admin.TwoFactor.RecoveryHashes, validSnapshotString); !ok {
		return domain.State{}, false
	}
	if dst.AdminLogins, ok = cloneSnapshotSlice(src.AdminLogins, normalizeSnapshotLogin); !ok {
		return domain.State{}, false
	}
	if dst.CAs, ok = cloneSnapshotMap(src.CAs, normalizeSnapshotCA); !ok {
		return domain.State{}, false
	}
	if dst.Credentials, ok = cloneSnapshotMap(src.Credentials, normalizeSnapshotCredential); !ok {
		return domain.State{}, false
	}
	if dst.Certificates, ok = cloneSnapshotMap(src.Certificates, normalizeSnapshotCertificate); !ok {
		return domain.State{}, false
	}
	if dst.Agents, ok = cloneSnapshotMap(src.Agents, normalizeSnapshotAgent); !ok {
		return domain.State{}, false
	}
	if dst.Tokens, ok = cloneSnapshotMap(src.Tokens, normalizeSnapshotToken); !ok {
		return domain.State{}, false
	}
	if dst.Tasks, ok = cloneSnapshotMap(src.Tasks, normalizeSnapshotTask); !ok {
		return domain.State{}, false
	}
	return dst, true
}

func cloneSnapshotMap[T any](src map[string]*T, normalize func(*T) bool) (map[string]*T, bool) {
	if src == nil {
		return nil, true
	}
	dst := make(map[string]*T, len(src))
	for key, value := range src {
		if !utf8.ValidString(key) {
			// JSON replaces invalid bytes and can merge distinct keys. Let the
			// original encoder and its key ordering decide that result.
			return nil, false
		}
		if value == nil {
			dst[key] = nil
			continue
		}
		copyValue := *value
		if !normalize(&copyValue) {
			return nil, false
		}
		dst[key] = &copyValue
	}
	return dst, true
}

func cloneSnapshotSlice[T any](src []T, normalize func(*T) bool) ([]T, bool) {
	if src == nil {
		return nil, true
	}
	dst := make([]T, 0)
	// Grow from zero as the JSON decoder does, including for empty arrays.
	for _, value := range src {
		if !normalize(&value) {
			return nil, false
		}
		dst = append(dst, value)
	}
	return dst, true
}

func validSnapshotString(value *string) bool { return utf8.ValidString(*value) }

func validSnapshotText(values ...string) bool {
	for _, value := range values {
		if !utf8.ValidString(value) {
			return false
		}
	}
	return true
}

func normalizeSnapshotTimes(fields ...*time.Time) bool {
	for _, field := range fields {
		if *field == (time.Time{}) {
			continue
		}
		if _, offset := field.Zone(); offset == 0 {
			// Both JSON and text write a zero offset as Z. UTC drops the
			// input location and monotonic clock reading, as parsing Z does.
			if second := field.Unix(); second < firstSnapshotUTCSecond || second > lastSnapshotUTCSecond {
				return false
			}
			*field = field.UTC()
			continue
		}
		// These methods use the same RFC 3339 formatter and parser as
		// time.Time's JSON methods, including offset precision and Local.
		var buffer [len(time.RFC3339Nano)]byte
		text, err := field.AppendText(buffer[:0])
		if err != nil || field.UnmarshalText(text) != nil {
			return false
		}
	}
	return true
}

func normalizeSnapshotLogin(login *domain.AdminLogin) bool {
	return validSnapshotText(login.Username, login.IP, login.Device, login.Browser, login.UserAgent,
		login.Fingerprint, login.FingerprintSource) && normalizeSnapshotTimes(&login.Time)
}

func normalizeSnapshotCA(ca *domain.ACMECA) bool {
	return validSnapshotText(ca.ID, ca.Name, ca.DirectoryURL) && normalizeSnapshotTimes(&ca.CreatedAt)
}

func normalizeSnapshotCredential(credential *domain.CloudflareCredential) bool {
	return validSnapshotText(credential.ID, credential.Name, credential.Token, credential.ZoneID, credential.AccountID,
		credential.Remark) && normalizeSnapshotTimes(&credential.CreatedAt)
}

func normalizeSnapshotCertificate(cert *domain.Certificate) bool {
	if !validSnapshotText(cert.ID, cert.RootDomain, cert.CredentialID, cert.ACMEID, string(cert.KeyType),
		string(cert.IssueStatus), string(cert.DeployStatus), cert.LastError) || !normalizeSnapshotTimes(&cert.CreatedAt) {
		return false
	}
	if cert.Current != nil {
		version := *cert.Current
		if !validSnapshotText(version.ID, version.Serial, version.CertFile, version.CAFile, version.FullchainFile,
			version.PrivkeyFile) || !normalizeSnapshotTimes(&version.IssuedAt, &version.ExpiresAt) {
			return false
		}
		cert.Current = &version
	}
	var ok bool
	if cert.SanDomains, ok = cloneSnapshotSlice(cert.SanDomains, validSnapshotString); !ok {
		return false
	}
	if cert.TargetAgents, ok = cloneSnapshotSlice(cert.TargetAgents, validSnapshotString); !ok {
		return false
	}
	cert.Deploys, ok = cloneSnapshotMap(cert.Deploys, normalizeSnapshotDeploy)
	return ok
}

func normalizeSnapshotDeploy(deploy *domain.AgentDeployState) bool {
	return validSnapshotText(deploy.AgentID, deploy.VersionID, string(deploy.Status), deploy.NginxStatus, deploy.Error,
		deploy.LastLog) && normalizeSnapshotTimes(&deploy.LastAttemptAt, &deploy.LastSuccessAt)
}

func normalizeSnapshotAgent(agent *domain.Agent) bool {
	return validSnapshotText(agent.ID, agent.Name, agent.Address, string(agent.Status), agent.Version, agent.GOOS,
		agent.GOARCH, string(agent.UpdateStatus), agent.UpdateTargetVersion, agent.UpdateError, agent.LastError,
		agent.DistSource) &&
		normalizeSnapshotTimes(&agent.RegisteredAt, &agent.CertExpiresAt, &agent.LastSeenAt)
}

func normalizeSnapshotToken(token *domain.TokenRecord) bool {
	if !validSnapshotText(token.Token, token.AgentID, token.AgentName, token.DistSource) ||
		!normalizeSnapshotTimes(&token.ExpiresAt, &token.UsedAt) {
		return false
	}
	if len(token.CertificateIDs) == 0 {
		// The JSON clone omits this empty slice and does not restore it.
		token.CertificateIDs = nil
		return true
	}
	var ok bool
	token.CertificateIDs, ok = cloneSnapshotSlice(token.CertificateIDs, validSnapshotString)
	return ok
}

func normalizeSnapshotTask(task *domain.Task) bool {
	return validSnapshotText(task.ID, task.Type, task.CertID, task.AgentID, string(task.Status), task.Error) &&
		normalizeSnapshotTimes(&task.CreatedAt, &task.StartedAt, &task.FinishedAt, &task.NextRunAt)
}
