package fsa

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fixtureVerificationCodes struct {
	code, revoked string
}

func (s *fixtureVerificationCodes) Issue(_ context.Context, _, code string, _ time.Duration) (string, error) {
	s.code = code
	return "fixture-issuance", nil
}

func (s *fixtureVerificationCodes) Consume(_ context.Context, _, code string) (bool, error) {
	matched := s.code != "" && code == s.code
	s.code = ""
	return matched, nil
}

func (s *fixtureVerificationCodes) Revoke(ctx context.Context, _, issuance string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.revoked = issuance
	s.code = ""
	return nil
}

type rejectedVerificationMail struct {
	cancel context.CancelFunc
	err    error
}

func (s rejectedVerificationMail) Send(_, _, _ string) error {
	s.cancel()
	return s.err
}

func TestSharedVerificationCodesAcrossAuthInstances(t *testing.T) {
	const member = "shared-fixture@example.com"
	store := &fixtureVerificationCodes{}
	base := createTestAuth()
	instance := func(sender ICodeSender) *Auth {
		return NewWithVerificationCodeStore(store, sender, base.Uc, base.Ev, base.Uiv, base.RefreshTokenStore, nil, base.Cfg)
	}
	issuer := instance(&MockSender{})
	if err := issuer.LoginStep1SendVerificationCode(t.Context(), member, ""); err != nil {
		t.Fatal(err)
	}
	code := store.code
	replacement := instance(&MockSender{})
	ok, session, err := replacement.LoginStep2ConfirmCode(t.Context(), member, code)
	if err != nil || !ok || session == nil || session.RefreshToken == nil {
		t.Fatalf("replacement did not issue a session: matched=%t, error=%v", ok, err)
	}
	ok, _, err = issuer.LoginStep2ConfirmCode(t.Context(), member, code)
	if err != nil || ok {
		t.Fatalf("reuse result: matched=%t, error=%v", ok, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rejected := errors.New("synthetic sender refusal")
	failing := instance(rejectedVerificationMail{cancel: cancel, err: rejected})
	err = failing.LoginStep1SendVerificationCode(ctx, member, "")
	if !errors.Is(err, rejected) || store.revoked != "fixture-issuance" || store.code != "" {
		t.Fatalf("failed send did not revoke the correct issuance: error=%v", err)
	}
}
