package provider

import (
	"crypto/subtle"
)

// ClientAssertionTypeJWT is the client_assertion_type of RFC 7523.
const ClientAssertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// ClientCredentials is what the client sent to authenticate at /token.
type ClientCredentials struct {
	ClientID      string
	ClientSecret  string
	AssertionType string
	Assertion     string
}

// AuthenticateClient identifies the client and reports whether it authenticated with a
// credential (secret, private_key_jwt or workload identity) rather than as a public client.
func (p *Provider) AuthenticateClient(cred ClientCredentials) (Client, bool, *Error) {
	if cred.ClientID == "" {
		return Client{}, false, ErrInvalidClient("missing client_id")
	}
	c, ok := p.Client(cred.ClientID)
	if !ok {
		return Client{}, false, ErrInvalidClient("unknown client_id: %q", cred.ClientID)
	}
	switch {
	case cred.Assertion != "":
		if cred.AssertionType != ClientAssertionTypeJWT {
			return Client{}, false, ErrInvalidClient("client_assertion_type must be %s", ClientAssertionTypeJWT)
		}
		if err := p.verifyClientAssertion(c.Client, cred.Assertion); err != nil {
			return Client{}, false, ErrInvalidClient("invalid client_assertion: %v", err)
		}
		return c, true, nil
	case cred.ClientSecret != "":
		if !c.Registered {
			return c, true, nil
		}
		if c.ClientSecret == "" || subtle.ConstantTimeCompare([]byte(cred.ClientSecret), []byte(c.ClientSecret)) != 1 {
			return Client{}, false, ErrInvalidClient("invalid client_secret")
		}
		return c, true, nil
	case c.Confidential():
		return Client{}, false, ErrInvalidClient(
			"%s is confidential: client_secret or client_assertion required", c.ClientID)
	}
	return c, false, nil
}
