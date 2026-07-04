package kinesis

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func authOf(req Request) string {
	for _, h := range req.Headers {
		if h[0] == "authorization" {
			return h[1]
		}
	}
	return ""
}

func sigOf(auth string) string {
	if i := strings.LastIndex(auth, "Signature="); i >= 0 {
		return auth[i+len("Signature="):]
	}
	return ""
}

func sign1(t *testing.T, p Params) string {
	t.Helper()
	req, err := PutRecords(p, []Record{{PartitionKey: "c1", Data: []byte("hello")}})
	if err != nil {
		t.Fatal(err)
	}
	return authOf(req)
}

var fixedTime = time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)

// TestSigV4Structure checks the Authorization header is a well-formed SigV4
// header with the right credential scope, signed-header list, and a 64-hex sig.
func TestSigV4Structure(t *testing.T) {
	auth := sign1(t, Params{Host: "localstack:4566", Region: "us-east-1", StreamName: "sql-audit", Time: fixedTime})
	re := regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=test/20260704/us-east-1/kinesis/aws4_request, ` +
		`SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=[0-9a-f]{64}$`)
	if !re.MatchString(auth) {
		t.Fatalf("not a well-formed SigV4 header:\n%s", auth)
	}
}

// TestSigV4DeterministicAndSensitive proves the signature is deterministic and
// actually incorporates every input (secret, region, date, host, payload) — this
// catches the classic SigV4 bugs (forgetting the payload hash, wrong scope, etc.).
func TestSigV4DeterministicAndSensitive(t *testing.T) {
	base := Params{Host: "localstack:4566", Region: "us-east-1", StreamName: "sql-audit", Time: fixedTime}
	s0 := sigOf(sign1(t, base))
	if s0 == "" {
		t.Fatal("empty signature")
	}
	if s0 != sigOf(sign1(t, base)) {
		t.Fatal("signing is not deterministic")
	}

	// The signature must incorporate these (secret key, region, date, host, payload).
	mutate := map[string]Params{
		"secret": func() Params { p := base; p.SecretKey = "another-secret"; return p }(),
		"region": func() Params { p := base; p.Region = "eu-west-1"; return p }(),
		"date":   func() Params { p := base; p.Time = base.Time.Add(24 * time.Hour); return p }(),
		"host":   func() Params { p := base; p.Host = "other-host:4566"; return p }(),
	}
	for name, p := range mutate {
		if sigOf(sign1(t, p)) == s0 {
			t.Errorf("signature did not change when %s changed — input not incorporated", name)
		}
	}

	// The access key ID is per SigV4 carried only in Credential=, NOT in the
	// signature (only the secret derives the signing key). So changing it must
	// change the Authorization header but leave the Signature identical.
	ak := base
	ak.AccessKey = "AKIDEXAMPLE"
	auth := sign1(t, ak)
	if sigOf(auth) != s0 {
		t.Error("access key ID must not affect the signature (SigV4 signs with the secret only)")
	}
	if !strings.Contains(auth, "Credential=AKIDEXAMPLE/") {
		t.Errorf("access key ID not reflected in Credential=: %s", auth)
	}
}

// TestSigV4PayloadSensitive proves the signature depends on the request body.
func TestSigV4PayloadSensitive(t *testing.T) {
	p := Params{Host: "h:4566", Region: "us-east-1", StreamName: "s", Time: fixedTime}
	r1, _ := PutRecords(p, []Record{{Data: []byte("AAAA")}})
	r2, _ := PutRecords(p, []Record{{Data: []byte("BBBB")}})
	if sigOf(authOf(r1)) == sigOf(authOf(r2)) {
		t.Fatal("signature does not depend on the payload")
	}
}

// TestSigV4SessionToken adds x-amz-security-token to both the request and the
// signed-header set when a session token is provided.
func TestSigV4SessionToken(t *testing.T) {
	p := Params{Host: "h:4566", Region: "us-east-1", StreamName: "s", Time: fixedTime, SessionToken: "tok123"}
	req, err := PutRecords(p, []Record{{Data: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	var hasTokenHeader bool
	for _, h := range req.Headers {
		if h[0] == "x-amz-security-token" && h[1] == "tok123" {
			hasTokenHeader = true
		}
	}
	if !hasTokenHeader {
		t.Error("x-amz-security-token header missing")
	}
	if !strings.Contains(authOf(req), "x-amz-security-token") {
		t.Error("session token not in SignedHeaders")
	}
}
