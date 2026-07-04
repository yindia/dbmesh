package kinesis

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestPutRecord(t *testing.T) {
	event := []byte(`{"operation":"SELECT"}`)
	req, err := PutRecord(Params{Host: "localstack:4566", Region: "us-east-1", StreamName: "sql-audit"}, "conn-7", event)
	if err != nil {
		t.Fatal(err)
	}

	hdr := map[string]string{}
	for _, h := range req.Headers {
		hdr[h[0]] = h[1]
	}
	if hdr[":method"] != "POST" || hdr[":path"] != "/" {
		t.Errorf("bad method/path: %v", hdr)
	}
	if hdr[":authority"] != "localstack:4566" {
		t.Errorf("bad authority: %q", hdr[":authority"])
	}
	if hdr["x-amz-target"] != targetPutRecord {
		t.Errorf("bad target: %q", hdr["x-amz-target"])
	}
	if hdr["content-type"] != "application/x-amz-json-1.1" {
		t.Errorf("bad content-type: %q", hdr["content-type"])
	}
	if hdr["authorization"] == "" {
		t.Error("missing authorization stub")
	}

	var body putRecordBody
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if body.StreamName != "sql-audit" || body.PartitionKey != "conn-7" {
		t.Errorf("bad body fields: %+v", body)
	}
	decoded, err := base64.StdEncoding.DecodeString(body.Data)
	if err != nil {
		t.Fatalf("Data not base64: %v", err)
	}
	if string(decoded) != string(event) {
		t.Errorf("round-trip mismatch: %q", decoded)
	}
}

func TestPutRecords(t *testing.T) {
	recs := []Record{
		{PartitionKey: "c1", Data: []byte(`{"op":"SELECT"}`)},
		{PartitionKey: "", Data: []byte(`{"op":"DROP"}`)},
	}
	req, err := PutRecords(Params{Host: "localstack:4566", StreamName: "sql-audit"}, recs)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{}
	for _, h := range req.Headers {
		hdr[h[0]] = h[1]
	}
	if hdr["x-amz-target"] != targetPutRecords {
		t.Errorf("bad target: %q", hdr["x-amz-target"])
	}
	var body putRecordsBody
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if body.StreamName != "sql-audit" || len(body.Records) != 2 {
		t.Fatalf("bad batch body: %+v", body)
	}
	if body.Records[1].PartitionKey != "0" {
		t.Errorf("empty partition key not defaulted: %q", body.Records[1].PartitionKey)
	}
	d, err := base64.StdEncoding.DecodeString(body.Records[0].Data)
	if err != nil || string(d) != `{"op":"SELECT"}` {
		t.Errorf("record data round-trip failed: %q (%v)", d, err)
	}
}

func TestPutRecordEmptyPartitionKey(t *testing.T) {
	req, err := PutRecord(Params{Host: "h", StreamName: "s"}, "", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	var body putRecordBody
	_ = json.Unmarshal(req.Body, &body)
	if body.PartitionKey != "0" {
		t.Errorf("empty partition key not defaulted: %q", body.PartitionKey)
	}
}
