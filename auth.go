package fsa

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"bytes"
	"context"
	"github.com/google/uuid"
	"html/template"
	"path/filepath"
	"runtime"

	"github.com/golang-jwt/jwt/v4"
)

type IAuthDb interface {
	StoreVerificationCode(email string, code string, expiresAt time.Time) error
	GetVerificationCode(email string) (code string, expiresAt time.Time, error error)
	RemoveVerificationCode(email string) error
}

// VerificationCodeStore lets a shared store match and consume a code atomically.
// Issue returns an identifier for revoking just that issuance if sending fails.
type VerificationCodeStore interface {
	Issue(ctx context.Context, email, code string, validFor time.Duration) (string, error)
	Consume(ctx context.Context, email, code string) (bool, error)
	Revoke(ctx context.Context, email, issuance string) error
}

var ErrVerificationCodeRateLimited = errors.New("wait before requesting another verification code")

type IUserCreator interface {
	CreateEmailVerifiedUserIfNotExists(ctx context.Context, email string) (id uuid.UUID, newUser bool, err error)
}

type ICodeSender interface {
	Send(to string, subject string, body string) error
}

type IEmailValidator interface {
	Validate(email string) bool
}

type IUserIdentityVerifier interface {
	CanLogin(email string) (bool, string, error)
}

type Key string

const ClaimsKey Key = "claims"
const UserEmailKey Key = "userEmail"
const UserIdKey Key = "userId"

type Config struct {
	AppName   string
	Logo      string
	Brand     string
	BrandLink string

	CodeValidityPeriod         time.Duration
	AccessTokenValidityPeriod  time.Duration
	RefreshTokenValidityPeriod time.Duration

	AccessTokenSecret  string
	RefreshTokenSecret string

	RateLimitPerSecond int

	ReturnUrls []string

	UseIdentity bool
}

type Token struct {
	Token       string
	TokenExpiry time.Time
}

type TokenResponse struct {
	AccessToken  *Token
	RefreshToken *Token
}

type EmailData struct {
	Link       string
	Code       string
	AppName    string
	AppNameL1  string
	AppNameEnd string
	Logo       string
	Brand      string
	BrandLink  string
}

type Auth struct {
	Db     IAuthDb
	Sender ICodeSender
	Uc     IUserCreator
	Ev     IEmailValidator
	Uiv    IUserIdentityVerifier

	EmailTemplate *template.Template

	Cfg *Config

	codes VerificationCodeStore
}

func NewWithVerificationCodeStore(codes VerificationCodeStore, sender ICodeSender, uc IUserCreator, ev IEmailValidator, uiv IUserIdentityVerifier, et *template.Template, cfg *Config) *Auth {
	auth := New(nil, sender, uc, ev, uiv, et, cfg)
	auth.codes = codes
	return auth
}

func New(db IAuthDb, sender ICodeSender, uc IUserCreator, ev IEmailValidator, uiv IUserIdentityVerifier, et *template.Template, cfg *Config) *Auth {
	return &Auth{
		Db:     db,
		Sender: sender,
		Uc:     uc,
		Ev:     ev,
		Uiv:    uiv,

		EmailTemplate: et,

		Cfg: cfg,
	}
}

func NewWithMemDbAndDefaultTemplate(sender ICodeSender, uc IUserCreator, cfg *Config) *Auth {
	return New(NewMemDb(), sender, uc, NewEmailValidator(), NewUserIdentityVerifier(), nil, cfg)
}

func (a *Auth) LoginStep1SendVerificationCode(ctx context.Context, email, returnUrl string) error {

	validEmail := a.Ev.Validate(email)
	if !validEmail {
		return fmt.Errorf("invalid email")
	}

	if a.Cfg.UseIdentity {
		canLogin, reason, err := a.Uiv.CanLogin(email)
		if !canLogin || err != nil {
			return fmt.Errorf("user cannot login %s", reason)
		}
	}

	loginURL, err := url.Parse(returnUrl)
	if err != nil {
		return fmt.Errorf("invalid return url: %w", err)
	}
	query, err := url.ParseQuery(loginURL.RawQuery)
	if err != nil {
		return fmt.Errorf("invalid return url query: %w", err)
	}

	code, err := generateCode()
	if err != nil {
		return err
	}
	var issuance string
	if a.codes != nil {
		issuance, err = a.codes.Issue(ctx, email, code, a.Cfg.CodeValidityPeriod)
	} else {
		err = a.Db.StoreVerificationCode(email, code, time.Now().Add(a.Cfg.CodeValidityPeriod))
	}
	if err != nil {
		return err
	}

	query.Set("code", code)
	query.Set("email", email)
	loginURL.RawQuery = query.Encode()
	body := a.ParseTemplate(loginURL.String(), code)
	err = a.Sender.Send(email, "Login Verification Code", body)
	if err != nil {
		var removalErr error
		if a.codes != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			removalErr = a.codes.Revoke(cleanup, email, issuance)
		} else {
			removalErr = a.Db.RemoveVerificationCode(email)
		}
		if removalErr != nil {
			return fmt.Errorf("failed to send code: %w; also failed to remove verification code: %v", err, removalErr)
		}
		return fmt.Errorf("failed to send code: %w", err)
	}

	return nil
}

func (a *Auth) LoginStep2ConfirmCode(ctx context.Context, email string, code string) (bool, *TokenResponse, error) {
	matched, err := a.consumeCode(ctx, email, code)
	if err != nil {
		return false, nil, err
	}
	if !matched {
		return false, nil, nil
	}

	// create user if not exists
	id, _, err := a.Uc.CreateEmailVerifiedUserIfNotExists(ctx, email)
	if err != nil {
		return false, nil, err
	}

	accessToken, err := createToken(map[string]interface{}{
		"id":    id,
		"email": email,
	}, a.Cfg.AccessTokenSecret, a.Cfg.AccessTokenValidityPeriod)
	if err != nil {
		return false, nil, err
	}

	refreshToken, err := createRefreshToken(id, email, a.Cfg.RefreshTokenSecret, a.Cfg.RefreshTokenValidityPeriod)
	if err != nil {
		return false, nil, err
	}

	return true, &TokenResponse{
		RefreshToken: refreshToken,
		AccessToken:  accessToken,
	}, nil
}

func (a *Auth) consumeCode(ctx context.Context, email string, code string) (bool, error) {
	if a.codes != nil {
		return a.codes.Consume(ctx, email, code)
	}
	dbCode, expiresAt, err := a.Db.GetVerificationCode(email)
	return code == dbCode && !expiresAt.Before(time.Now()), err
}

func (a *Auth) RefreshToken(ctx context.Context, rt string) (*TokenResponse, error) {
	token, err := jwt.Parse(rt, func(token *jwt.Token) (interface{}, error) {
		return []byte(a.Cfg.RefreshTokenSecret), nil
	})
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid claims")
	}

	email, ok := claims["email"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid claims")
	}

	id, ok := claims["id"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid claims")
	}

	idUUID, err := uuid.Parse(id)
	if err != nil {
		return nil, err
	}

	accessToken, err := createToken(map[string]interface{}{
		"id":    id,
		"email": email,
	}, a.Cfg.AccessTokenSecret, a.Cfg.AccessTokenValidityPeriod)
	if err != nil {
		return nil, err
	}

	refreshToken, err := createRefreshToken(idUUID, email, a.Cfg.RefreshTokenSecret, a.Cfg.RefreshTokenValidityPeriod)
	if err != nil {
		return nil, err
	}

	return &TokenResponse{
		RefreshToken: refreshToken,
		AccessToken:  accessToken,
	}, nil
}

func generateCode() (string, error) {
	number, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", number.Int64()), nil
}

func createToken(claims map[string]interface{}, secret string, validityPeriod time.Duration) (*Token, error) {
	token := jwt.New(jwt.SigningMethodHS256)

	expiresAt := time.Now().Add(validityPeriod)

	claims["exp"] = expiresAt.Unix()
	token.Claims = jwt.MapClaims(claims)

	mySigningKey := []byte(secret)
	str, err := token.SignedString(mySigningKey)
	if err != nil {
		return nil, err
	}

	return &Token{
		Token:       str,
		TokenExpiry: expiresAt,
	}, nil
}

func createRefreshToken(id uuid.UUID, email, secret string, validityPeriod time.Duration) (*Token, error) {
	token := jwt.New(jwt.SigningMethodHS256)

	expiresAt := time.Now().Add(validityPeriod)

	claims := jwt.MapClaims{
		"id":    id.String(),
		"email": email,
		"exp":   expiresAt.Unix(),
	}
	token.Claims = claims

	mySigningKey := []byte(secret)
	str, err := token.SignedString(mySigningKey)
	if err != nil {
		return nil, err
	}

	return &Token{
		Token:       str,
		TokenExpiry: expiresAt,
	}, nil
}

func (a *Auth) ParseTemplate(link, code string) string {
	data := EmailData{
		Link:      link,
		Code:      code,
		AppName:   a.Cfg.AppName,
		Logo:      a.Cfg.Logo,
		Brand:     a.Cfg.Brand,
		BrandLink: a.Cfg.BrandLink,
	}

	r := []rune(a.Cfg.AppName)
	data.AppNameL1 = string(r[0])
	data.AppNameEnd = string(r[1:])

	tpl := a.EmailTemplate

	if a.EmailTemplate == nil {
		_, filename, _, ok := runtime.Caller(0)
		if !ok {
			panic("No caller information")
		}
		templatePath := filepath.Join(filepath.Dir(filename), "email_template.gohtml")
		var err error
		tpl, err = template.ParseFiles(templatePath)
		if err != nil {
			panic(err)
		}
	}

	var body bytes.Buffer
	err := tpl.ExecuteTemplate(&body, "email", data)
	if err != nil {
		panic(err)
	}

	return body.String()
}
