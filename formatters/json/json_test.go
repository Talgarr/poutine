package json

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/boostsecurityio/poutine/models"
	"github.com/boostsecurityio/poutine/opa"
	"github.com/boostsecurityio/poutine/results"
	"github.com/stretchr/testify/require"
)

func TestRuleDataSurvivesJSONExport(t *testing.T) {
	ctx := context.Background()
	engine, err := opa.NewOpa(ctx, &models.Config{})
	require.NoError(t, err)

	// Exercise the stock findings query and typed decoding before formatting.
	var report results.FindingsResult
	err = engine.Eval(ctx, `data.poutine.queries.findings.result with data.rules as {
		"example": {
			"rule": {"id": "example", "level": "warning"},
			"results": [{
				"rule_id": "example", "purl": "pkg:github/example/repo",
				"meta": {"path": "workflow.yml", "line": 7, "job": "build", "step": 2,
					"data": {"evidence_refs": ["job:build"],
						"context": {"permissions": null, "matches": [], "enabled": true,
							"opaque_id": 9007199254740993}}}
			}]
		}
	}`, nil, &report)
	require.NoError(t, err)
	require.Len(t, report.Findings, 1)
	ordinary := results.Finding{
		RuleId: "example", Purl: "pkg:github/example/repo",
		Meta: results.FindingMeta{Path: "workflow.yml", Line: 7, Job: "build", Step: "2"},
	}
	require.Equal(t, ordinary.GenerateFindingFingerprint(), report.Findings[0].GenerateFindingFingerprint())
	want := `{"evidence_refs":["job:build"],"context":{"permissions":null,"matches":[],"enabled":true,"opaque_id":9007199254740993}}`
	require.JSONEq(t, want, string(report.Findings[0].Meta.Data))

	packages := []*models.PackageInsights{{FindingsResults: report}}
	for _, withPath := range []bool{false, true} {
		name := "standard"
		if withPath {
			name = "with_path"
		}
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer
			formatter := NewFormat(engine, "json", &output)
			if withPath {
				err = formatter.FormatWithPath(ctx, packages, nil)
			} else {
				err = formatter.Format(ctx, packages)
			}
			require.NoError(t, err)
			var exported results.FindingsResult
			require.NoError(t, json.Unmarshal(output.Bytes(), &exported))
			require.Len(t, exported.Findings, 1)
			finding := exported.Findings[0]
			require.JSONEq(t, want, string(finding.Meta.Data))
			// JSONEq compares numbers as float64 and cannot detect rounding here.
			require.Contains(t, string(finding.Meta.Data), `9007199254740993`)
			finding.Meta.Data = nil
			expected := ordinary
			if withPath {
				expected.Meta.Path = ""
				expected.Meta.BlobSHA = "workflow"
			}
			require.Equal(t, expected, finding)
		})
	}
}

func TestLegacyMetadataOmitsData(t *testing.T) {
	encoded, err := json.Marshal(results.FindingMeta{Job: "build"})
	require.NoError(t, err)
	require.JSONEq(t, `{"job":"build"}`, string(encoded))
}

func TestCatalogueEvidenceKeepsOnlyReachableRecords(t *testing.T) {
	ctx := context.Background()
	engine, err := opa.NewOpa(ctx, &models.Config{DisableBuiltinRules: true})
	require.NoError(t, err)
	var report results.FindingsResult
	err = engine.Eval(ctx, `data.poutine.queries.findings.result with data.rules as {
		"visible": {"rule": {"id": "visible", "level": "warning"}, "results": [
			{"rule_id": "visible", "purl": "package", "meta": {"data": {"evidence_refs": ["one", "two"]}}}
		]},
		"hidden": {"rule": {"id": "hidden", "level": "error"}, "results": [
			{"rule_id": "hidden", "purl": "package", "meta": {"data": {"evidence_refs": ["pruned"]}}}
		]},
		"__pkgsupply_evidence": {"rule": {"id": "__pkgsupply_evidence", "level": "note"}, "results": [
			{"rule_id": "__pkgsupply_evidence", "purl": "package", "meta": {"data": {"evidence_id": "one", "payload": {"context_ref": "shared"}}}},
			{"rule_id": "__pkgsupply_evidence", "purl": "package", "meta": {"data": {"evidence_id": "two", "payload": {"context_refs": ["shared"]}}}},
			{"rule_id": "__pkgsupply_evidence", "purl": "package", "meta": {"data": {"evidence_id": "shared", "payload": {}}}},
			{"rule_id": "__pkgsupply_evidence", "purl": "other-package", "meta": {"data": {"evidence_id": "shared", "payload": {}}}},
			{"rule_id": "__pkgsupply_evidence", "purl": "package", "meta": {"data": {"evidence_id": "pruned", "payload": {}}}}
		]}
	} with data.config.skip as [{"level": ["error"]}]`, nil, &report)
	require.NoError(t, err)
	var roots []string
	edges := map[string][]string{}
	for _, finding := range report.Findings {
		require.Equal(t, "package", finding.Purl)
		var data struct {
			ID   string   `json:"evidence_id"`
			Refs []string `json:"evidence_refs"`
			Link struct {
				Ref  string   `json:"context_ref"`
				Refs []string `json:"context_refs"`
			} `json:"payload"`
		}
		require.NoError(t, json.Unmarshal(finding.Meta.Data, &data))
		if finding.RuleId == "visible" {
			require.Nil(t, roots)
			roots = data.Refs
			continue
		}
		require.Equal(t, "__pkgsupply_evidence", finding.RuleId)
		require.NotContains(t, edges, data.ID)
		edges[data.ID] = data.Link.Refs
		if data.Link.Ref != "" {
			edges[data.ID] = append(edges[data.ID], data.Link.Ref)
		}
	}
	require.Equal(t, []string{"one", "two"}, roots)
	require.Equal(t, map[string][]string{"one": {"shared"}, "two": {"shared"}, "shared": nil}, edges)
}
