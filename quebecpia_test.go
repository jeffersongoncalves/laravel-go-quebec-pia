package quebecpia_test

import (
	"encoding/json"
	"reflect"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	"github.com/jeffersongoncalves/laravel-go-quebec"
	"github.com/jeffersongoncalves/laravel-go-quebec-governance"
	"github.com/jeffersongoncalves/laravel-go-quebec-pia"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestScoresRisks(t *testing.T) {
	for _, c := range []struct {
		l, i int
		want quebecpia.RiskLevel
	}{{1, 2, quebecpia.Low}, {3, 1, quebecpia.Medium}, {2, 3, quebecpia.High}} {
		if got := must(quebecpia.Score(c.l, c.i)); got != c.want {
			t.Errorf("%d x %d = %s", c.l, c.i, got)
		}
	}
	if _, err := quebecpia.Score(4, 1); err == nil {
		t.Error("4 is out of range")
	}
}

func TestAssessmentLifecycleAndCandidates(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			quebec.New(func(cfg *privacy.Config) {
				cfg.Models = []privacy.Model{
					{Name: "Patient", Table: "patients", Fields: []privacy.Field{
						quebec.Describe(privacy.Field{Column: "diagnosis"}, quebec.Details{Category: quebec.Sensitive}),
					}},
					{Name: "Visitor", Table: "visitors", Fields: []privacy.Field{
						quebec.Describe(privacy.Field{Column: "location"}, quebec.Details{Profiling: true}),
						quebec.Describe(privacy.Field{Column: "email"}, quebec.Details{OutsideQuebec: true}),
					}},
				}
			}),
			quebecgovernance.New(),
			quebecpia.New(func(cfg *quebecpia.Config) { cfg.ReviewEvery = privacy.Days(-1) }),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	governance, pia := quebecgovernance.From(ctx), quebecpia.From(ctx)

	care := must(governance.Add(ctx, quebecgovernance.Activity{Name: "Patient care", Purpose: "Treat patients", Models: []string{"Patient"}}))
	analytics := must(governance.Add(ctx, quebecgovernance.Activity{Name: "Analytics", Purpose: "Measure visits", Models: []string{"Visitor"}}))
	must(governance.Add(ctx, quebecgovernance.Activity{Name: "Payroll", Purpose: "Pay staff",
		OutsideQuebec: []quebecgovernance.Place{{Place: "Ontario"}}}))
	must(governance.Add(ctx, quebecgovernance.Activity{Name: "Billing", Purpose: "Invoices"}))

	names := func() map[string][]string {
		found := map[string][]string{}
		for _, c := range must(quebecpia.Candidates(ctx)) {
			found[c.Activity.Name] = c.Reasons
		}
		return found
	}
	if got := names(); !reflect.DeepEqual(got, map[string][]string{"Analytics": {"profiling", "outside_quebec"},
		"Patient care": {"sensitive"}, "Payroll": {"outside_quebec"}}) {
		t.Fatalf("candidates = %v", got)
	}

	content := quebecpia.Content{Title: "Patient records", ProcessingActivityID: &care.ID}
	a := must(quebecpia.Draft(ctx, content))
	if a.Type != quebecpia.Project {
		t.Errorf("type = %s", a.Type)
	}
	if pia.Approve(ctx, &a, "Bia") == nil {
		t.Error("no risks yet")
	}
	bad := content
	bad.Risks = []quebecpia.Risk{{Title: "x", Likelihood: 0, Impact: 1}}
	if _, err := quebecpia.Draft(ctx, bad); err == nil {
		t.Error("likelihood 0")
	}

	content.Risks = []quebecpia.Risk{
		quebecpia.Risk{Title: "Leak of diagnoses", Threat: quebecpia.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	}
	ok(t, quebecpia.Revise(ctx, &a, content))
	if must(a.HighestRisk(false)) != quebecpia.High || must(a.HighestRisk(true)) != quebecpia.Medium || !a.AllowsCommunication() {
		t.Error("highest risk; projects never block")
	}

	ok(t, pia.Approve(ctx, &a, "Bia"))
	if !a.IsApproved() || len(must(quebecpia.DueForReview(ctx))) != 1 {
		t.Error("approved, review interval of -1 day")
	}

	var exported map[string]any
	ok(t, json.Unmarshal(must(json.Marshal(must(quebecpia.Export(ctx, a)))), &exported))
	risk := exported["risks"].([]any)[0].(map[string]any)
	if exported["type"] != "project" || exported["processing_activity"] != "Patient care" || risk["threat"] != "data_disclosure" ||
		risk["level"] != "high" || exported["highest_residual_risk"] != "medium" {
		t.Errorf("exported = %v", exported)
	}
	client.Command("quebec:pia").AssertSuccessful().
		AssertOutputContains("Patient records | project | approved (review due) | 1 risk(s) | highest high (medium residual)").
		AssertOutputContains("No assessment for [Payroll]: outside_quebec")

	content.PersonInChargeOpinion = "Ok"
	ok(t, quebecpia.Revise(ctx, &a, content))
	if a.IsApproved() || a.ApprovedBy != nil {
		t.Errorf("edits send it back to draft: %+v", a)
	}

	// A project assessment does not cover the transfer outside Quebec.
	outside := quebecpia.Content{Title: "Analytics in the US", Type: quebecpia.OutsideQuebec,
		ProcessingActivityID: &analytics.ID, Risks: content.Risks}
	transfer := must(quebecpia.Draft(ctx, outside))
	if transfer.AllowsCommunication() {
		t.Error("not approved")
	}
	if pia.Approve(ctx, &transfer, "Bia") == nil {
		t.Error("destination and adequate protection first")
	}
	adequate := true
	outside.Destination, outside.AdequateProtection = "United States", &adequate
	ok(t, quebecpia.Revise(ctx, &transfer, outside))
	ok(t, pia.Approve(ctx, &transfer, "Bia"))
	if !transfer.AllowsCommunication() {
		t.Error("approved with adequate protection")
	}
	if got := names(); !reflect.DeepEqual(got, map[string][]string{"Analytics": {"profiling"}, "Payroll": {"outside_quebec"}}) {
		t.Errorf("candidates = %v", got)
	}
}
