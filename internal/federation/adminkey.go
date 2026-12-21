package federation

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// The header MW Web Admin uses to say which signed-in person is acting.
const OperatorHeader = "X-MW-Operator"

var operatorName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// ParseAdminKey reads ADMIN_API_KEY: 32 random bytes in base64url. Quotes, padding and
// the standard base64 alphabet spell the same bytes, so they are accepted.
func ParseAdminKey(value string) (string, error) {
	key := strings.TrimRight(strings.Trim(strings.TrimSpace(value), `"'`), "=")
	key = strings.NewReplacer("+", "-", "/", "_").Replace(key)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil || len(raw) != 32 || len(key) != base64.RawURLEncoding.EncodedLen(32) {
		return "", errors.New("ADMIN_API_KEY must be 32 random bytes in base64url (43 characters)")
	}
	return key, nil
}

// OperatorFrom names who Web Admin says is acting, for the audit trail.
func OperatorFrom(r *http.Request) string {
	operator := r.Header.Get(OperatorHeader)
	if !operatorName.MatchString(operator) {
		operator = "unknown"
	}
	return "web-admin:" + operator
}

// MatchesAdminKey reports whether the request carries exactly one bearer token equal to key.
func MatchesAdminKey(r *http.Request, key string) bool {
	values := r.Header.Values("Authorization")
	if key == "" || len(values) != 1 {
		return false
	}
	token, found := strings.CutPrefix(values[0], "Bearer ")
	return found && subtle.ConstantTimeCompare([]byte(token), []byte(key)) == 1
}
