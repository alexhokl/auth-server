package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/alexhokl/auth-server/db"
	"github.com/alexhokl/helper/jsonhelper"
	"github.com/gin-gonic/gin"
	session "github.com/go-session/session/v3"
	"github.com/go-webauthn/webauthn/webauthn"
)

type oidcSession struct {
	State                   string `json:"state"`
	PKCECodeChallengeMethod string `json:"pkce_code_challenge_method"`
	PKCECodeChallenge       string `json:"pkce_code_challenge"`
	PKCECodeVerifier        string `json:"pkce_code_verifier"`
	Nonce                   string `json:"nonce,omitempty"`
	RedirectURI             string `json:"redirect_uri"`
	IsSignUp                bool   `json:"is_sign_up"`
}

const sessionEmailKey = "email"
const sessionIsAuthenticatedKey = "is_authenticated"
const sessionAuthenticatedAtKey = "authenticated_at"
const sessionWebAuthnSessionKey = "webauthn_session"
const sessionRedirectURLKey = "redirect_uri"
const sessionOIDCKey = "oidc"

func getEmailFromSession(c *gin.Context) string {
	return getEmailFromSessionFromRequest(c.Writer, c.Request)
}

func getEmailFromSessionFromRequest(w http.ResponseWriter, r *http.Request) string {
	email, ok := getValueFromSessionFromRequest(w, r, sessionEmailKey)
	if !ok {
		return ""
	}
	return email.(string)
}

func getAuthenticatedEmailFromGinContext(c *gin.Context) string {
	return getAuthenticatedEmail(c.Writer, c.Request)
}

func getAuthenticatedEmail(w http.ResponseWriter, r *http.Request) string {
	emailFromSession := getEmailFromSessionFromRequest(w, r)
	if emailFromSession == "" {
		return ""
	}
	authenticatedValue, ok := getValueFromSessionFromRequest(w, r, sessionIsAuthenticatedKey)
	if !ok {
		return ""
	}
	authenticated := authenticatedValue.(bool)
	if !authenticated {
		return ""
	}
	return emailFromSession
}

func isAuthenticated(c *gin.Context) bool {
	emailFromSession := getEmailFromSession(c)
	if emailFromSession == "" {
		return false
	}
	authenticated, ok := getValueFromSession(c, sessionIsAuthenticatedKey)
	if !ok {
		return false
	}
	return authenticated.(bool)
}

// hasValidAuthenticatedSession returns true if the session is authenticated
// and its user has neither been disabled nor deleted since; an authenticated
// session failing the check is signed out.
func hasValidAuthenticatedSession(c *gin.Context) (bool, error) {
	if !isAuthenticated(c) {
		return false, nil
	}
	dbConn, ok := getDatabaseConnectionFromContext(c)
	if !ok {
		return false, fmt.Errorf("missing configuration for database")
	}
	email := getEmailFromSession(c)
	valid := false
	// a session authenticated before the time was recorded is invalid
	if authenticatedAt, ok := getAuthenticatedAt(c); ok {
		var err error
		valid, err = db.IsIssuedForActiveUser(dbConn, email, authenticatedAt)
		if err != nil {
			return false, err
		}
	}
	if !valid {
		slog.Warn(
			"Session of a disabled, deleted or revoked user",
			slog.String("email", email),
		)
		if err := unsetAuthenticatedEmail(c); err != nil {
			return false, err
		}
	}
	return valid, nil
}

func getAuthenticatedAt(c *gin.Context) (time.Time, bool) {
	value, ok := getValueFromSession(c, sessionAuthenticatedAtKey)
	if !ok {
		return time.Time{}, false
	}
	// stored as a string since session values are serialised as JSON
	valueString, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	authenticatedAt, err := time.Parse(time.RFC3339Nano, valueString)
	if err != nil {
		return time.Time{}, false
	}
	return authenticatedAt, true
}

func setAuthenticationToSession(c *gin.Context, isAuthenticated bool) error {
	if !isKeyExistInSession(c, sessionEmailKey) {
		return fmt.Errorf("email is not set in session")
	}
	values := map[string]interface{}{
		sessionIsAuthenticatedKey: isAuthenticated,
	}
	if isAuthenticated {
		values[sessionAuthenticatedAtKey] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	return setValuesToSession(c, values)
}

// setEmailToSession sets the email of a sign-in in progress. Any previous
// authentication is removed in the same save so that an authenticated session
// cannot be switched to another user.
func setEmailToSession(c *gin.Context, email string) error {
	store, err := getSessionStoreFromRequest(c.Writer, c.Request)
	if err != nil {
		return err
	}
	store.Set(sessionEmailKey, email)
	store.Delete(sessionIsAuthenticatedKey)
	store.Delete(sessionAuthenticatedAtKey)
	return store.Save()
}

// setAuthenticatedEmailToSession marks the session as authenticated as email
// in a single save.
func setAuthenticatedEmailToSession(c *gin.Context, email string) error {
	return setValuesToSession(c, map[string]interface{}{
		sessionEmailKey:           email,
		sessionIsAuthenticatedKey: true,
		sessionAuthenticatedAtKey: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func unsetAuthenticatedEmail(c *gin.Context) error {
	store, err := getSessionStoreFromRequest(c.Writer, c.Request)
	if err != nil {
		return err
	}
	store.Delete(sessionEmailKey)
	store.Delete(sessionIsAuthenticatedKey)
	store.Delete(sessionAuthenticatedAtKey)
	if err := store.Save(); err != nil {
		return err
	}
	return nil
}

func setWebAuthnSession(c *gin.Context, webAuthnSession *webauthn.SessionData) error {
	json, err := jsonhelper.GetJSONString(webAuthnSession)
	if err != nil {
		return err
	}
	return setValuesToSession(c, map[string]interface{}{
		sessionWebAuthnSessionKey: json,
	})
}

func getWebAuthnSession(c *gin.Context) (*webauthn.SessionData, error) {
	webAuthnSessionValue, ok := getValueFromSession(c, sessionWebAuthnSessionKey)
	if !ok {
		return nil, fmt.Errorf("webauthn session is not set")
	}
	sessionValueString, ok := webAuthnSessionValue.(string)
	if !ok {
		return nil, fmt.Errorf("webauthn session is not a string")
	}
	var session webauthn.SessionData
	if err := jsonhelper.ParseJSONString(sessionValueString, &session); err != nil {
		return nil, fmt.Errorf("unable to parse webauthn session: %w", err)
	}
	return &session, nil
}

// unsetWebAuthnSession removes the WebAuthn session so that its challenge
// cannot be used again.
func unsetWebAuthnSession(c *gin.Context) error {
	store, err := getSessionStoreFromRequest(c.Writer, c.Request)
	if err != nil {
		return err
	}
	store.Delete(sessionWebAuthnSessionKey)
	return store.Save()
}

func setOIDCSession(c *gin.Context, oidcSession *oidcSession) error {
	json, err := jsonhelper.GetJSONString(oidcSession)
	if err != nil {
		return err
	}
	return setValuesToSession(c, map[string]interface{}{
		sessionOIDCKey: json,
	})
}

func getOIDCSession(c *gin.Context) (*oidcSession, error) {
	oidcSessionValue, ok := getValueFromSession(c, sessionOIDCKey)
	if !ok {
		return nil, fmt.Errorf("session [%s] is not set", sessionOIDCKey)
	}
	sessionValueString, ok := oidcSessionValue.(string)
	if !ok {
		return nil, fmt.Errorf("session [%s] is not a string", sessionOIDCKey)
	}
	var session oidcSession
	if err := jsonhelper.ParseJSONString(sessionValueString, &session); err != nil {
		return nil, fmt.Errorf("unable to parse session [%s]: %w", sessionOIDCKey, err)
	}
	return &session, nil
}

func deleteOIDCSession(c *gin.Context) error {
	store, err := getSessionStoreFromRequest(c.Writer, c.Request)
	if err != nil {
		return err
	}
	store.Delete(sessionOIDCKey)
	if err := store.Save(); err != nil {
		return err
	}
	return nil
}

func setValuesToSession(c *gin.Context, keyValues map[string]interface{}) error {
	store, err := getSessionStoreFromRequest(c.Writer, c.Request)
	if err != nil {
		return err
	}
	for key, value := range keyValues {
		store.Set(key, value)
	}
	if err := store.Save(); err != nil {
		return err
	}
	return nil
}

func getValueFromSession(c *gin.Context, key string) (interface{}, bool) {
	return getValueFromSessionFromRequest(c.Writer, c.Request, key)
}

func getValueFromSessionFromRequest(w http.ResponseWriter, r *http.Request, key string) (interface{}, bool) {
	store, err := getSessionStoreFromRequest(w, r)
	if err != nil {
		return nil, false
	}
	return store.Get(key)
}

func isKeyExistInSession(c *gin.Context, key string) bool {
	_, ok := getValueFromSession(c, key)
	return ok
}

func getSessionStoreFromRequest(w http.ResponseWriter, r *http.Request) (session.Store, error) {
	store, err := session.Start(r.Context(), w, r)
	if err != nil {
		slog.Error(
			"failed to get session store",
			slog.String("error", err.Error()),
		)
	}
	return store, err
}
