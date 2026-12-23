package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/mailer"
)

// brokenSettings fails every read with a fixed error, which the mailer returns
// as it is. Tests cannot reach an SMTP server.
type brokenSettings struct {
	setting.Repository
	err error
}

func (b brokenSettings) Get(context.Context, string, int64) (*setting.Setting, error) {
	return nil, b.err
}

// logText is everything logged, lowercased.
func (l *mailLogin) logText(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, e := range l.logs.All() {
		raw, err := json.Marshal(e.ContextMap())
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(strings.ToLower(e.Message) + " " + string(raw) + "\n")
	}
	return strings.ToLower(b.String())
}

func TestMailedCredential_SendFailureLogsUserNotAddress(t *testing.T) {
	for _, path := range []string{magicPath, forgotPath} {
		t.Run(path, func(t *testing.T) {
			// An SMTP refusal names the recipient, and servers echo it in any case.
			refused := errors.New("smtp rcpt " + storedEmail + ": 550 <alice@example.com> user unknown")
			l := newMailLogin(t, mailer.New(setting.NewService(brokenSettings{err: refused}, nil)))
			l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
			l.ask(t, path, "alice@example.com")

			got := l.logText(t)
			if strings.Contains(got, "alice@") {
				t.Errorf("the log carries the address:\n%s", got)
			}
			if !strings.Contains(got, "user unknown") {
				t.Errorf("the cause is missing:\n%s", got)
			}
			for _, e := range l.logs.All() {
				if e.ContextMap()["user_id"] != extUser {
					t.Errorf("%q does not name the user: %v", e.Message, e.ContextMap())
				}
			}
			if l.logs.Len() != 2 {
				t.Errorf("%d log entries, want the failure and the dev fallback", l.logs.Len())
			}
		})
	}
}

type brokenEmailHolder struct{ user.Repository }

func (brokenEmailHolder) GetByEmail(context.Context, int64, string) (*user.User, error) {
	return nil, errors.New("database is down")
}

func TestMailedCredential_LookupFailureLogsMaskedAddress(t *testing.T) {
	for _, path := range []string{magicPath, forgotPath} {
		t.Run(path, func(t *testing.T) {
			l := newMailLogin(t, nil)
			l.module.Repo = brokenEmailHolder{l.module.Repo}
			l.ask(t, path, "alice@example.com")
			got := l.logText(t)
			if strings.Contains(got, "alice@") {
				t.Errorf("the log carries the address:\n%s", got)
			}
			if !strings.Contains(got, "a***e@example.com") || !strings.Contains(got, "database is down") {
				t.Errorf("want the masked address and the cause:\n%s", got)
			}
		})
	}
}
