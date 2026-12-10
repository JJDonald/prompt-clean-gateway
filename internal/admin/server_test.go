package admin

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/debugbuf"
)

func setupTestAdmin(t *testing.T, adminKey string) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "ag.json")
	tmPath := filepath.Join(dir, "ag-tools.json")
	for _, path := range []string{rulesPath, tmPath} {
		if err := os.WriteFile(path, []byte(`{"enabled":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.GatewayConfig{
		Listen:      "127.0.0.1:0",
		AdminListen: "127.0.0.1:0",
		AdminKey:    adminKey,
		Profiles: []config.ProfileConfig{
			{
				Name:            "antigravity",
				PathPrefix:      "/ag",
				Upstream:        "http://127.0.0.1:22122",
				Provider:        "antigravity",
				RulesFile:       rulesPath,
				ToolMappingFile: tmPath,
			},
		},
	}
	if err := config.NormalizeAndValidate(cfg, dir); err != nil {
		t.Fatalf("validate: %v", err)
	}
	store, err := config.NewStore(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ring := debugbuf.New(false, 20, 2000)
	srv := NewServer("test", store, ring)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, rulesPath
}

func doAdminJSON(t *testing.T, method, url, token, ifMatch, body string) (*http.Response, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

func TestAdminCRUDCASDryRunReloadAndDebug(t *testing.T) {
	const key = "secret-admin-key"
	ts, rulesPath := setupTestAdmin(t, key)

	// /healthz works without auth
	rH, dH := doAdminJSON(t, http.MethodGet, ts.URL+"/healthz", "", "", "")
	if rH.StatusCode != http.StatusOK || dH["data"].(map[string]any)["status"] != "ok" {
		t.Fatalf("healthz failed: status=%d body=%v", rH.StatusCode, dH)
	}

	// /api/v1/profiles rejects missing/bad token
	rUnauth, _ := doAdminJSON(t, http.MethodGet, ts.URL+"/api/v1/profiles", "", "", "")
	if rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rUnauth.StatusCode)
	}

	// GET initial empty rules
	r0, d0 := doAdminJSON(t, http.MethodGet, ts.URL+"/api/v1/profiles/antigravity/rules", key, "", "")
	if r0.StatusCode != http.StatusOK {
		t.Fatalf("get rules: %d %v", r0.StatusCode, d0)
	}
	rev0 := d0["data"].(map[string]any)["revision"].(string)

	// POST create rule 1
	r1, d1 := doAdminJSON(t, http.MethodPost, ts.URL+"/api/v1/profiles/antigravity/rules/items", key, rev0, `{
		"id":"r1","name":"Rule 1","enabled":true,"match":{"providers":["antigravity"]},"targets":["system"],
		"action":{"type":"replace","mode":"literal","pattern":"FOO","replacement":"BAR"}
	}`)
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("create r1: %d %v", r1.StatusCode, d1)
	}
	rev1 := d1["data"].(map[string]any)["revision"].(string)

	// Stale revision rejected with 409
	rStale, _ := doAdminJSON(t, http.MethodPatch, ts.URL+"/api/v1/profiles/antigravity/rules/settings", key, rev0, `{"enabled":false}`)
	if rStale.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on stale If-Match, got %d", rStale.StatusCode)
	}

	// POST create rule 2 without id -> auto-generated rule-*
	r2, d2 := doAdminJSON(t, http.MethodPost, ts.URL+"/api/v1/profiles/antigravity/rules/items", key, rev1, `{
		"name":"Auto Rule","enabled":true,"match":{},"targets":["all"],
		"action":{"type":"wrap","mode":"literal","patterns":["敏感"],"prefix":"[","suffix":"]"}
	}`)
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("create auto rule: %d %v", r2.StatusCode, d2)
	}
	rulesList := d2["data"].(map[string]any)["rules"].([]any)
	autoID := rulesList[1].(map[string]any)["id"].(string)
	if !strings.HasPrefix(autoID, "rule-") {
		t.Fatalf("expected auto rule- id, got %q", autoID)
	}
	rev2 := d2["data"].(map[string]any)["revision"].(string)

	// PUT reorder
	rOrd, dOrd := doAdminJSON(t, http.MethodPut, ts.URL+"/api/v1/profiles/antigravity/rules/order", key, rev2, `{"ruleIds":["`+autoID+`","r1"]}`)
	if rOrd.StatusCode != http.StatusOK {
		t.Fatalf("reorder: %d %v", rOrd.StatusCode, dOrd)
	}
	rev3 := dOrd["data"].(map[string]any)["revision"].(string)

	// Verify persisted atomically on disk
	diskBytes, err := os.ReadFile(rulesPath)
	if err != nil || !strings.Contains(string(diskBytes), autoID) {
		t.Fatalf("expected persisted rules file on disk: err=%v", err)
	}

	// POST dry-run /test (samples mode, automatically defaults provider=antigravity)
	rTest, dTest := doAdminJSON(t, http.MethodPost, ts.URL+"/api/v1/profiles/antigravity/rules/test", key, "", `{
		"model":"gemini-4-neon-high",
		"protocol":"responses",
		"samples":{"system":"FOO 和 敏感"}
	}`)
	if rTest.StatusCode != http.StatusOK {
		t.Fatalf("test: %d %v", rTest.StatusCode, dTest)
	}
	afterSys := dTest["data"].(map[string]any)["after"].(map[string]any)["system"].(string)
	if afterSys != "BAR 和 [敏感]" {
		t.Fatalf("unexpected dry-run after.system: %q", afterSys)
	}

	// DELETE r1
	rDel, _ := doAdminJSON(t, http.MethodDelete, ts.URL+"/api/v1/profiles/antigravity/rules/items/r1", key, rev3, "")
	if rDel.StatusCode != http.StatusOK {
		t.Fatalf("delete r1: %d", rDel.StatusCode)
	}

	// Debug toggle
	rDbg, dDbg := doAdminJSON(t, http.MethodPatch, ts.URL+"/api/v1/debug", key, "", `{"enabled":true,"bufferSize":15}`)
	if rDbg.StatusCode != http.StatusOK || dDbg["data"].(map[string]any)["enabled"] != true {
		t.Fatalf("patch debug: %d %v", rDbg.StatusCode, dDbg)
	}
	rClr, dClr := doAdminJSON(t, http.MethodDelete, ts.URL+"/api/v1/debug", key, "", "")
	if rClr.StatusCode != http.StatusOK || dClr["data"].(map[string]any)["count"].(float64) != 0 {
		t.Fatalf("clear debug: %d %v", rClr.StatusCode, dClr)
	}

	// Manual reload
	rRel, _ := doAdminJSON(t, http.MethodPost, ts.URL+"/api/v1/reload", key, "", "")
	if rRel.StatusCode != http.StatusOK {
		t.Fatalf("reload: %d", rRel.StatusCode)
	}

	// Tool mapping GET / PUT + CAS + collision rejection + /test body preview
	rTM0, dTM0 := doAdminJSON(t, http.MethodGet, ts.URL+"/api/v1/profiles/antigravity/tool-mapping", key, "", "")
	if rTM0.StatusCode != http.StatusOK {
		t.Fatalf("get tool-mapping: %d %v", rTM0.StatusCode, dTM0)
	}
	tmRev0 := dTM0["data"].(map[string]any)["revision"].(string)

	// Reject non-bijective collision with 400
	rTMBad, _ := doAdminJSON(t, http.MethodPut, ts.URL+"/api/v1/profiles/antigravity/tool-mapping", key, tmRev0, `{"enabled":true,"exact":{"a":"dup","b":"dup"}}`)
	if rTMBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-bijective tool mapping, got %d", rTMBad.StatusCode)
	}

	// Update tool mapping with CAS
	rTM1, dTM1 := doAdminJSON(t, http.MethodPut, ts.URL+"/api/v1/profiles/antigravity/tool-mapping", key, tmRev0, `{
		"enabled":true,"rewritePromptRefs":true,"exact":{"shell_execute":"run_command"},"prefixes":[{"from":"openbear_","to":"ws_"}]
	}`)
	if rTM1.StatusCode != http.StatusOK || dTM1["data"].(map[string]any)["enabled"] != true {
		t.Fatalf("put tool-mapping: %d %v", rTM1.StatusCode, dTM1)
	}

	// Stale revision rejected with 409
	rTMStale, _ := doAdminJSON(t, http.MethodPut, ts.URL+"/api/v1/profiles/antigravity/tool-mapping", key, tmRev0, `{"enabled":false}`)
	if rTMStale.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on stale tool-mapping revision, got %d", rTMStale.StatusCode)
	}

	// Dry-run /test with raw body returns toolMappings too
	rTMTest, dTMTest := doAdminJSON(t, http.MethodPost, ts.URL+"/api/v1/profiles/antigravity/rules/test", key, "", `{
		"protocol":"responses",
		"model":"gemini-4",
		"body":{"model":"gemini-4","tools":[{"type":"function","name":"openbear_memory","description":"d"}],"input":"hi"}
	}`)
	if rTMTest.StatusCode != http.StatusOK {
		t.Fatalf("test with tool-mapping: %d %v", rTMTest.StatusCode, dTMTest)
	}
	tmMap := dTMTest["data"].(map[string]any)["toolMappings"].(map[string]any)
	if tmMap["openbear_memory"] != "ws_memory" {
		t.Fatalf("expected toolMappings in dry-run test output, got %v", dTMTest)
	}
}
