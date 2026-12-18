package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testZone    = "Example.COM."
	testOwner   = "_acme-challenge.sub.Example.COM."
	testValue   = "Challenge-1_test"
	testRecords = "/v1/dns/domains/Z1/records"
	testRecord  = `{"id":"R1","domain_id":"Z1","name":"_acme-challenge.sub.example.com","type":"TXT","data":"Challenge-1_test","ttl":300}`
)

type dnsStep struct {
	request string
	status  int
	body    string
	total   int
}

// Check the order of API requests, including that no mutation happens before
// the last page has been validated.
func dnsClient(t *testing.T, steps ...dnsStep) *Client {
	t.Helper()
	var count atomic.Int32
	t.Cleanup(func() {
		if got := int(count.Load()); got != len(steps) {
			t.Errorf("got %d requests, want %d", got, len(steps))
		}
	})
	return testClient(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method == "GET" && r.URL.Path == "/v1/dns/domains" && q.Get("search_pattern") == "example.com" {
			io.WriteString(w, `[{"name":"example.com","id":"Z1","delegation_status":"delegated"}]`)
			return
		}
		got := r.Method + " " + r.URL.Path
		if r.Method == "GET" {
			got += " page " + q.Get("page")
			if q.Get("type") != "TXT" || q.Get("per_page") != "100" {
				t.Errorf("unexpected list query %s", r.URL)
			}
		}
		i := int(count.Add(1)) - 1
		if i >= len(steps) || steps[i].request != got {
			t.Errorf("unexpected request %d: %s", i+1, got)
			w.WriteHeader(500)
			return
		}
		if r.Method == "POST" {
			want := map[string]any{"name": "_acme-challenge.sub.example.com", "type": "TXT", "data": testValue, "ttl": float64(300)}
			var body map[string]any
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body, want) {
				t.Errorf("unexpected TXT request %v", body)
			}
		}
		step := steps[i]
		if step.total > 0 {
			w.Header().Set("X-Total", strconv.Itoa(step.total))
		}
		w.WriteHeader(step.status)
		if step.body != "" {
			io.WriteString(w, step.body)
		}
	})
}

func listTXT(page, total int, records ...string) dnsStep {
	return dnsStep{fmt.Sprintf("GET %s page %d", testRecords, page), 200, "[" + strings.Join(records, ",") + "]", total}
}

func TestPresentTXT(t *testing.T) {
	other := strings.Replace(testRecord, testValue, strings.ToLower(testValue), 1)
	existing := strings.Replace(testRecord, "_acme-challenge.sub.example.com", testOwner, 1)
	c := dnsClient(t,
		listTXT(1, 1, other),
		dnsStep{"POST " + testRecords, 201, testRecord, 0},
		listTXT(1, 2, other), listTXT(2, 2, existing),
	)
	for range 2 {
		if err := c.PresentTXT(t.Context(), testZone, testOwner, testValue); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPresentTXTConflict(t *testing.T) {
	for _, found := range []bool{false, true} {
		var records []string
		if found {
			records = []string{testRecord}
		}
		c := dnsClient(t, listTXT(1, 0), dnsStep{"POST " + testRecords, 409, "test-secret", 0}, listTXT(1, 0, records...))
		err := c.PresentTXT(t.Context(), testZone, testOwner, testValue)
		if found != (err == nil) || err != nil && strings.Contains(err.Error(), "test-secret") {
			t.Errorf("record present %t, unexpected conflict result %v", found, err)
		}
	}
}

func TestPresentTXTRejectsUnexpectedRecord(t *testing.T) {
	for _, body := range []string{
		strings.Replace(testRecord, "Z1", "Z2", 1), strings.Replace(testRecord, "R1", "../secret", 1),
		strings.Replace(testRecord, "TXT", "CNAME", 1), strings.Replace(testRecord, "sub", "wrong", 1),
		strings.Replace(testRecord, testValue, "other", 1),
	} {
		c := dnsClient(t, listTXT(1, 0), dnsStep{"POST " + testRecords, 201, body, 0})
		if err := c.PresentTXT(t.Context(), testZone, testOwner, testValue); err == nil || strings.Contains(err.Error(), testValue) {
			t.Errorf("unexpected create result %v", err)
		}
	}
}

func TestCleanUpTXT(t *testing.T) {
	other := strings.Replace(testRecord, "R1", "untouched", 1)
	c := dnsClient(t,
		listTXT(1, 6, testRecord, strings.Replace(other, testValue, strings.ToLower(testValue), 1)),
		listTXT(2, 6, strings.Replace(other, "Z1", "Z2", 1), strings.Replace(other, "TXT", "CNAME", 1)),
		listTXT(3, 6, strings.Replace(other, "sub", "another", 1), strings.Replace(testRecord, "R1", "R2", 1)),
		dnsStep{"DELETE " + testRecords + "/R1", 204, "", 0},
		dnsStep{"DELETE " + testRecords + "/R2", 404, "", 0},
		listTXT(1, 0),
	)
	for range 2 {
		if err := c.CleanUpTXT(t.Context(), testZone, testOwner, testValue); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCleanUpTXTRejectsInvalidPage(t *testing.T) {
	for _, badPage := range []dnsStep{
		listTXT(2, 2, strings.Replace(testRecord, "R1", "../bad", 1)),
		listTXT(2, 2),
		{"GET " + testRecords + " page 2", 500, "test-secret", 0},
	} {
		c := dnsClient(t, listTXT(1, 2, testRecord), badPage)
		if err := c.CleanUpTXT(t.Context(), testZone, testOwner, testValue); err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Errorf("unexpected cleanup result %v", err)
		}
	}
}

func TestCleanUpTXTDeleteFailure(t *testing.T) {
	for _, code := range []int{200, 403, 500} {
		c := dnsClient(t, listTXT(1, 1, testRecord), dnsStep{"DELETE " + testRecords + "/R1", code, "test-secret", 0})
		if err := c.CleanUpTXT(t.Context(), testZone, testOwner, testValue); err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Errorf("unexpected delete result %v", err)
		}
	}
}

func TestTXTRejectsUnsafeOwners(t *testing.T) {
	c := testClient(t, func(_ http.ResponseWriter, _ *http.Request) { t.Error("unsafe name reached the API") })
	for _, name := range []string{"example.com", "_acme-challenge.badexample.com", "_acme-challenge.example.com.evil", "_acme-challenge..example.com", "_acme-challenge.foo/bar.example.com", "_acme-challenge-foo.example.com", "x._acme-challenge.example.com"} {
		if c.PresentTXT(t.Context(), testZone, name, testValue) == nil || c.CleanUpTXT(t.Context(), testZone, name, testValue) == nil {
			t.Errorf("unexpectedly accepted %q", name)
		}
	}
}
