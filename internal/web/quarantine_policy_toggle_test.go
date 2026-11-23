package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/spire-uem/spire-uem/internal/types"
)

// The policies table toggles allowed_in_quarantine in place: an htmx request gets the
// updated row back, the page lists the toggle, and non-security admins are refused.
func TestPolicies_QuarantineToggleRendersRow(t *testing.T) {
	e := newAPIEnv(t)
	ctx := context.Background()
	pol, err := e.repo.CreatePolicy(ctx, e.uniq("qtoggle"), "", types.PolicyTypeDconfSetting, json.RawMessage(`{"file_name":"q"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	sec := e.mkPATFor(types.RoleSecurityAdmin, nil)
	op := e.mkPATFor(types.RoleOperator, nil)
	path := "/admin/policies/" + pol.ID + "/quarantine-allowed"

	hx := func(token, allowed string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"allowed": {allowed}}.Encode()))
		req.RemoteAddr = "192.0.2.31:4000"
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("HX-Target", "policy-row-"+pol.ID)
		rec := httptest.NewRecorder()
		e.router.ServeHTTP(rec, req)
		return rec
	}
	allowedNow := func() bool {
		ids, err := e.repo.PolicyIDsAllowedInQuarantine(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ids[pol.ID]
	}

	if rec := hx(op, "true"); rec.Code != http.StatusForbidden {
		t.Errorf("operator toggle: %d, want 403", rec.Code)
	}
	if allowedNow() {
		t.Fatal("refused toggle changed the policy")
	}

	rec := hx(sec, "true")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `id="policy-row-`+pol.ID+`"`) || !strings.Contains(body, "ALLOWED") {
		t.Fatalf("toggle on: %d, want the updated row: %s", rec.Code, body)
	}
	if !strings.Contains(body, `&#34;allowed&#34;: &#34;false&#34;`) && !strings.Contains(body, `"allowed": "false"`) {
		t.Errorf("row's next click should withhold the policy: %s", body)
	}
	if !allowedNow() {
		t.Fatal("toggle on was not stored")
	}

	rec = hx(sec, "false")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WITHHELD") {
		t.Fatalf("toggle off: %d %s", rec.Code, rec.Body.String())
	}
	if allowedNow() {
		t.Fatal("toggle off was not stored")
	}

	// JSON callers still get JSON.
	if got := e.formPost(path, sec, url.Values{"allowed": {"true"}}); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"allowed_in_quarantine":true`) {
		t.Errorf("JSON toggle: %d %s", got.Code, got.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/policies", nil)
	req.Header.Set("Authorization", "Bearer "+sec)
	page := httptest.NewRecorder()
	e.router.ServeHTTP(page, req)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `/admin/policies/`+pol.ID+`/quarantine-allowed`) {
		t.Errorf("policies page has no quarantine toggle for the policy: %d", page.Code)
	}
}
