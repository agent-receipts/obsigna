//go:build integration

package crosssdk_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// groundedCorpusPath is the corpus scripts/grounded_vectors/generate.py
// writes. Edit the generator, not the JSON.
const groundedCorpusPath = "grounded_tier_vectors.json"

// TestGroundedCorpusUpToDate fails when the committed corpus differs from what
// its generator produces, so a hand edit to the JSON cannot drift from the
// case definitions.
func TestGroundedCorpusUpToDate(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to check the corpus against its generator: %v", err)
	}
	out, err := exec.Command(python, "-I", "../scripts/grounded_vectors/generate.py", "--check").CombinedOutput()
	if err != nil {
		t.Fatalf("grounded corpus is stale or the generator failed: %v\n%s", err, out)
	}
}

// TestGroundedCorpusGenerator runs the generator's own unit tests, which no
// other CI job runs. The cross-sdk-tests workflow triggers on cross-sdk-tests/**
// changes (including the corpus) but not on scripts/grounded_vectors/** alone.
func TestGroundedCorpusGenerator(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to run the corpus generator's tests: %v", err)
	}
	out, err := exec.Command(python, "-I", "../scripts/grounded_vectors/test_generate.py").CombinedOutput()
	if err != nil {
		t.Fatalf("corpus generator tests failed: %v\n%s", err, out)
	}
}

// The grounded-tier corpus deliberately includes receipts that fail the
// receipt schema, because spec §7.9 defines how a verifier treats them
// (unreadable timestamps, unreadable stated grant times, empty scopes). Each
// such case is marked "schema_valid": false so outside verifiers can tell
// them apart. This test keeps the flag honest: every unmarked case must build
// a schema-valid receipt, and every marked case must not.
func TestGroundedCorpusSchemaValidityFlag(t *testing.T) {
	schema := loadSchema(t)

	raw, err := os.ReadFile(groundedCorpusPath)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Name        string `json:"name"`
			SchemaValid *bool  `json:"schema_valid"`
			Receipt     struct {
				RiskLevel       string          `json:"risk_level"`
				PrincipalID     string          `json:"principal_id"`
				ActionTimestamp string          `json:"action_timestamp"`
				Authorization   json.RawMessage `json:"authorization"`
			} `json:"receipt"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}

	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			subject := map[string]any{
				"principal": map[string]any{"id": c.Receipt.PrincipalID},
				"action": map[string]any{
					"id":         "act_00000000-0000-0000-0000-000000000001",
					"type":       "filesystem.file.write",
					"risk_level": c.Receipt.RiskLevel,
					"timestamp":  c.Receipt.ActionTimestamp,
				},
				"outcome": map[string]any{"status": "success"},
				"chain": map[string]any{
					"sequence":              1,
					"previous_receipt_hash": nil,
					"chain_id":              "chain-1",
				},
			}
			if len(c.Receipt.Authorization) > 0 && string(c.Receipt.Authorization) != "null" {
				var auth any
				if err := json.Unmarshal(c.Receipt.Authorization, &auth); err != nil {
					t.Fatalf("authorization: %v", err)
				}
				subject["authorization"] = auth
			}
			receipt := map[string]any{
				"@context":          []any{"https://www.w3.org/ns/credentials/v2", "https://agentreceipts.ai/context/v4"},
				"id":                "urn:receipt:00000000-0000-4000-8000-000000000001",
				"type":              []any{"VerifiableCredential", "AgentReceipt"},
				"version":           "0.7.0",
				"issuer":            map[string]any{"id": "did:key:z6Mk1"},
				"issuanceDate":      "2026-03-01T12:30:00Z",
				"credentialSubject": subject,
				"proof": map[string]any{
					"type":               "Ed25519Signature2020",
					"created":            "2026-03-01T12:30:00Z",
					"verificationMethod": "did:key:z6Mk1#key-1",
					"proofPurpose":       "assertionMethod",
					"proofValue":         "u" + strings.Repeat("A", 86),
				},
			}
			// Round-trip so the validator sees plain JSON types.
			b, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			var doc any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}

			verr := schema.Validate(doc)
			valid := verr == nil
			wantValid := c.SchemaValid == nil || *c.SchemaValid
			if c.SchemaValid != nil && *c.SchemaValid {
				t.Errorf(`only "schema_valid": false is meaningful; omit the field for valid cases`)
			}
			if valid != wantValid {
				t.Errorf("receipt schema-valid = %v, but the case is marked schema_valid = %v: %v", valid, wantValid, verr)
			}
		})
	}
}
