// Package kinesis builds the HTTP request for a Kinesis PutRecord call issued
// via the proxy-wasm DispatchHttpCall host function. The WASM sandbox cannot
// open sockets or use the AWS SDK, so the AWS JSON protocol is hand-rolled.
//
// Requests are signed with AWS Signature Version 4 (crypto/hmac + crypto/sha256,
// both TinyGo-safe). Credentials come from Params (default to the LocalStack
// dummy "test"/"test", which LocalStack accepts and real AWS validates), and the
// signing timestamp is supplied by the caller so signing stays pure/testable.
package kinesis

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const service = "kinesis"

// X-Amz-Target values.
const (
	targetPutRecord  = "Kinesis_20131202.PutRecord"
	targetPutRecords = "Kinesis_20131202.PutRecords"
	contentType      = "application/x-amz-json-1.1"
)

// Record is one event to publish (raw bytes; base64-encoded at marshal time).
type Record struct {
	PartitionKey string
	Data         []byte
}

// Params configures request construction and SigV4 signing.
type Params struct {
	Host       string // :authority (e.g. localstack:4566); also the signed host
	Region     string // SigV4 region (default us-east-1)
	StreamName string
	// AccessKey/SecretKey/SessionToken are the SigV4 credentials. Empty
	// access/secret default to the LocalStack dummy "test".
	AccessKey    string
	SecretKey    string
	SessionToken string
	// Time is the signing timestamp (x-amz-date + credential scope date). The
	// caller supplies it (time.Now() in the filter) so signing is deterministic
	// in tests. A zero Time signs against the zero date (valid for LocalStack).
	Time time.Time
}

// Request is a ready-to-dispatch HTTP request.
type Request struct {
	Headers [][2]string
	Body    []byte
}

type putRecordBody struct {
	StreamName   string `json:"StreamName"`
	PartitionKey string `json:"PartitionKey"`
	Data         string `json:"Data"` // base64-encoded record payload
}

// PutRecord builds the DispatchHttpCall request for a single event. partitionKey
// distributes records across shards; the raw event bytes are base64-encoded per
// the Kinesis API contract.
func PutRecord(p Params, partitionKey string, event []byte) (Request, error) {
	if partitionKey == "" {
		partitionKey = "0"
	}
	body, err := json.Marshal(putRecordBody{
		StreamName:   p.StreamName,
		PartitionKey: partitionKey,
		Data:         base64.StdEncoding.EncodeToString(event),
	})
	if err != nil {
		return Request{}, err
	}
	return request(p, targetPutRecord, body), nil
}

type putRecordsBody struct {
	StreamName string           `json:"StreamName"`
	Records    []putRecordEntry `json:"Records"`
}

type putRecordEntry struct {
	PartitionKey string `json:"PartitionKey"`
	Data         string `json:"Data"`
}

// PutRecords builds a batched DispatchHttpCall request for multiple events (the
// off-hot-path eventing path). Callers must respect the Kinesis 500-record limit.
func PutRecords(p Params, recs []Record) (Request, error) {
	entries := make([]putRecordEntry, len(recs))
	for i, r := range recs {
		pk := r.PartitionKey
		if pk == "" {
			pk = "0"
		}
		entries[i] = putRecordEntry{PartitionKey: pk, Data: base64.StdEncoding.EncodeToString(r.Data)}
	}
	body, err := json.Marshal(putRecordsBody{StreamName: p.StreamName, Records: entries})
	if err != nil {
		return Request{}, err
	}
	return request(p, targetPutRecords, body), nil
}

func request(p Params, target string, body []byte) Request {
	amzDate := p.Time.UTC().Format("20060102T150405Z")
	headers := [][2]string{
		{":method", "POST"},
		{":path", "/"},
		{":authority", p.Host},
		{"content-type", contentType},
		{"x-amz-target", target},
		{"x-amz-date", amzDate},
	}
	if p.SessionToken != "" {
		headers = append(headers, [2]string{"x-amz-security-token", p.SessionToken})
	}
	headers = append(headers, [2]string{"authorization", sign(p, target, amzDate, body)})
	return Request{Headers: headers, Body: body}
}

// sign computes the AWS SigV4 Authorization header for the request. The host is
// carried by the HTTP/2 :authority pseudo-header (which Envoy sends), so it is
// signed but not added as a literal header.
func sign(p Params, target, amzDate string, body []byte) string {
	access, secret := p.AccessKey, p.SecretKey
	if access == "" {
		access = "test" // LocalStack dummy credential
	}
	if secret == "" {
		secret = "test"
	}
	region := p.Region
	if region == "" {
		region = "us-east-1"
	}
	dateStamp := amzDate[:8] // YYYYMMDD prefix of YYYYMMDDTHHMMSSZ

	// Signed headers (lowercase, sorted). host is derived from :authority.
	signable := map[string]string{
		"content-type": contentType,
		"host":         p.Host,
		"x-amz-date":   amzDate,
		"x-amz-target": target,
	}
	if p.SessionToken != "" {
		signable["x-amz-security-token"] = p.SessionToken
	}
	names := make([]string, 0, len(signable))
	for n := range signable {
		names = append(names, n)
	}
	sort.Strings(names)
	var canon strings.Builder
	for _, n := range names {
		canon.WriteString(n)
		canon.WriteByte(':')
		// AWS "Trimall": strip leading/trailing and collapse interior whitespace
		// runs to a single space. (Our header values never contain interior
		// whitespace, but match the spec exactly so this stays correct if they do.)
		canon.WriteString(strings.Join(strings.Fields(signable[n]), " "))
		canon.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")

	canonicalRequest := "POST\n/\n\n" + canon.String() + "\n" + signedHeaders + "\n" + hexSHA256(body)
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hexSHA256([]byte(canonicalRequest))

	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	return "AWS4-HMAC-SHA256 " +
		"Credential=" + access + "/" + scope + ", " +
		"SignedHeaders=" + signedHeaders + ", " +
		"Signature=" + signature
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
