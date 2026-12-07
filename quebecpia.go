// Package quebecpia is Quebec Law 25 privacy impact assessments (évaluation des facteurs relatifs à
// la vie privée, EFVP) for Laravel for Go: a project assessment (s. 3.3), one before communicating
// personal information outside Quebec (s. 17) or for research (s. 21). Score its risks (likelihood
// x impact, 1 to 3, LINDDUN threats) before and after the measures, record the person in charge's
// opinion, conclude on adequate protection outside Quebec, approve it and review it periodically.
// Candidates lists the processing activities that likely need one.
package quebecpia

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	"github.com/jeffersongoncalves/laravel-go-quebec"
	"github.com/jeffersongoncalves/laravel-go-quebec-governance"
)

// Statuses.
const (
	StatusDraft    = "draft"
	StatusApproved = "approved"
)

// AssessmentType is what the assessment is for.
type AssessmentType string

const (
	// Project is a project to acquire, develop or overhaul an information system or electronic
	// service delivery involving personal information (s. 3.3). Consult the person in charge from
	// the outset. The default.
	Project AssessmentType = "project"
	// OutsideQuebec is before communicating personal information outside Quebec (s. 17): its
	// sensitivity, the purposes, the protection measures, including contractual ones, and the legal
	// framework of the destination.
	OutsideQuebec AssessmentType = "outside_quebec"
	// Research is a communication for study, research or statistics without consent (s. 21).
	Research AssessmentType = "research"
)

// Threat is a LINDDUN privacy threat category.
type Threat string

const (
	Linking        Threat = "linking"
	Identifying    Threat = "identifying"
	NonRepudiation Threat = "non_repudiation"
	Detecting      Threat = "detecting"
	DataDisclosure Threat = "data_disclosure"
	Unawareness    Threat = "unawareness"
	NonCompliance  Threat = "non_compliance"
)

// RiskLevel is low, medium or high (ordered).
type RiskLevel int

const (
	Low RiskLevel = iota + 1
	Medium
	High
)

func (l RiskLevel) String() string {
	switch l {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return ""
}

func (l RiskLevel) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Score is likelihood x impact: 6 or more is high, 3 or more medium, else low. Both go from 1 to 3.
func Score(likelihood, impact int) (RiskLevel, error) {
	if likelihood < 1 || likelihood > 3 || impact < 1 || impact > 3 {
		return 0, fmt.Errorf("quebecpia: likelihood and impact go from 1 to 3, got %d x %d", likelihood, impact)
	}
	switch n := likelihood * impact; {
	case n >= 6:
		return High, nil
	case n >= 3:
		return Medium, nil
	}
	return Low, nil
}

// Risk is a risk as stored. The residual values (after the measures) default to the initial ones.
type Risk struct {
	Title              string `json:"title"`
	Threat             Threat `json:"threat,omitempty"`
	Likelihood         int    `json:"likelihood"`
	Impact             int    `json:"impact"`
	Measures           string `json:"measures,omitempty"`
	ResidualLikelihood int    `json:"residual_likelihood,omitempty"`
	ResidualImpact     int    `json:"residual_impact,omitempty"`
}

// Mitigated returns the risk with the measures taken and the likelihood and impact left after them.
func (r Risk) Mitigated(measures string, likelihood, impact int) Risk {
	r.Measures, r.ResidualLikelihood, r.ResidualImpact = measures, likelihood, impact
	return r
}

// Level is the risk before the measures.
func (r Risk) Level() (RiskLevel, error) { return Score(r.Likelihood, r.Impact) }

// ResidualLevel is the risk after the measures.
func (r Risk) ResidualLevel() (RiskLevel, error) {
	likelihood, impact := r.ResidualLikelihood, r.ResidualImpact
	if likelihood == 0 {
		likelihood = r.Likelihood
	}
	if impact == 0 {
		impact = r.Impact
	}
	return Score(likelihood, impact)
}

// Content is what an assessment says. Changing it after approval sends it back to draft.
type Content struct {
	Title string
	// Type defaults to Project.
	Type                 AssessmentType
	ProcessingActivityID *int64
	// Description is the processing and the information it collects.
	Description string
	// Necessity and proportionality.
	Necessity string
	Risks     []Risk
	// PersonInChargeOpinion: consulted from the outset of the project (s. 3.3).
	PersonInChargeOpinion string
	// Destination, outside Quebec: the province or country (s. 17).
	Destination string
	// LegalFramework, outside Quebec: of the destination and its privacy principles (s. 17).
	LegalFramework string
	// AdequateProtection, outside Quebec: the information would receive adequate protection (s. 17).
	AdequateProtection *bool
	// Portability, project: the system can communicate computerized information in a structured,
	// commonly used format (s. 3.3).
	Portability *bool
}

// Assessment is a stored privacy impact assessment, proportionate to the sensitivity, purpose,
// quantity, distribution and medium of the information (ss. 3.3 and 17).
type Assessment struct {
	ID    int64
	Title string
	Type  AssessmentType
	// ProcessingActivityID is a quebecgovernance.ProcessingActivity.
	ProcessingActivityID  *int64
	Description           *string
	Necessity             *string
	Risks                 *db.JSON[[]Risk]
	PersonInChargeOpinion *string
	Destination           *string
	LegalFramework        *string
	AdequateProtection    *bool
	Portability           *bool
	Status                string
	ApprovedAt            *time.Time
	ApprovedBy            *string
	NextReviewAt          *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

func (Assessment) TableName() string { return "quebec_impact_assessments" }

// RiskList is the assessed risks.
func (a Assessment) RiskList() []Risk {
	if a.Risks == nil {
		return nil
	}
	return a.Risks.V
}

// HighestRisk is the highest level, after the measures (residual) or before; 0 without risks.
func (a Assessment) HighestRisk(residual bool) (RiskLevel, error) {
	var highest RiskLevel
	for _, r := range a.RiskList() {
		level, err := r.Level()
		if residual {
			level, err = r.ResidualLevel()
		}
		if err != nil {
			return 0, err
		}
		highest = max(highest, level)
	}
	return highest, nil
}

func (a Assessment) IsApproved() bool { return a.Status == StatusApproved }

// AllowsCommunication: outside Quebec, communicate only once approved, with adequate protection
// (s. 17). Other types never block the communication.
func (a Assessment) AllowsCommunication() bool {
	return a.Type != OutsideQuebec || (a.IsApproved() && a.AdequateProtection != nil && *a.AdequateProtection)
}

// IsReviewDue reports an approved assessment past its review date.
func (a Assessment) IsReviewDue() bool {
	return a.IsApproved() && a.NextReviewAt != nil && a.NextReviewAt.Before(time.Now())
}

// Config is the review interval.
type Config struct {
	// ReviewEvery: default a year; QUEBEC_PIA_REVIEW_MONTHS sets it in months.
	ReviewEvery privacy.Period
}

// Package registers the quebec_impact_assessments migration and quebec:pia.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	p := &Package{configure: configure, config: Config{ReviewEvery: privacy.Years(1)}}
	for _, c := range configure {
		c(&p.config)
	}
	return p
}

// Register reads QUEBEC_PIA_REVIEW_MONTHS, adds the migration, the command and the service.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := Config{ReviewEvery: privacy.Years(1)}
	if months := app.Env().Int("QUEBEC_PIA_REVIEW_MONTHS", 0); months != 0 {
		cfg.ReviewEvery = privacy.Months(months)
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	app.Migrations(Migrations...)
	app.Commands(&PiaCommand{})
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

func validate(risks []Risk) error {
	for _, r := range risks {
		if _, err := r.Level(); err != nil {
			return err
		}
		if _, err := r.ResidualLevel(); err != nil {
			return err
		}
	}
	return nil
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func risksOf(risks []Risk) *db.JSON[[]Risk] {
	if risks == nil {
		risks = []Risk{}
	}
	j := db.NewJSON(risks)
	return &j
}

func typeOf(c Content) AssessmentType {
	if c.Type == "" {
		return Project
	}
	return c.Type
}

// Draft starts an assessment, as a draft. It fails for a risk scored outside 1 to 3.
func Draft(ctx context.Context, c Content) (Assessment, error) {
	if err := validate(c.Risks); err != nil {
		return Assessment{}, err
	}
	a := Assessment{Title: c.Title, Type: typeOf(c), ProcessingActivityID: c.ProcessingActivityID,
		Description: opt(c.Description), Necessity: opt(c.Necessity), Risks: risksOf(c.Risks),
		PersonInChargeOpinion: opt(c.PersonInChargeOpinion), Destination: opt(c.Destination),
		LegalFramework: opt(c.LegalFramework), AdequateProtection: c.AdequateProtection, Portability: c.Portability,
		Status: StatusDraft}
	err := model.Create(ctx, &a)
	return a, err
}

// Revise replaces the content. An approved assessment goes back to draft: it must be approved again.
func Revise(ctx context.Context, a *Assessment, c Content) error {
	if err := validate(c.Risks); err != nil {
		return err
	}
	return model.Update(ctx, a, db.Values{"title": c.Title, "type": typeOf(c), "processing_activity_id": c.ProcessingActivityID,
		"description": opt(c.Description), "necessity": opt(c.Necessity), "risks": risksOf(c.Risks),
		"person_in_charge_opinion": opt(c.PersonInChargeOpinion), "destination": opt(c.Destination),
		"legal_framework": opt(c.LegalFramework), "adequate_protection": c.AdequateProtection, "portability": c.Portability,
		"status": StatusDraft, "approved_at": nil, "approved_by": nil, "next_review_at": nil})
}

// Approve approves the assessment, with the next review after ReviewEvery. It needs at least one
// risk and, outside Quebec, a destination and a conclusion on adequate protection (s. 17).
func (p *Package) Approve(ctx context.Context, a *Assessment, by string) error {
	if len(a.RiskList()) == 0 {
		return fmt.Errorf("quebecpia: assess at least one risk before approving [%s]", a.Title)
	}
	if a.Type == OutsideQuebec && (a.Destination == nil || strings.TrimSpace(*a.Destination) == "" || a.AdequateProtection == nil) {
		return fmt.Errorf("quebecpia: name the destination and conclude on adequate protection before approving [%s] (s. 17)", a.Title)
	}
	now := date.Now(ctx).UTC()
	every := p.config.ReviewEvery
	return model.Update(ctx, a, db.Values{"status": StatusApproved, "approved_at": now, "approved_by": by,
		"next_review_at": now.AddDate(every.Years, every.Months, every.Days)})
}

// DueForReview returns the approved assessments past their review date.
func DueForReview(ctx context.Context) ([]Assessment, error) {
	return model.Query[Assessment]().WhereEq("status", StatusApproved).Where("next_review_at", "<", date.Now(ctx).UTC()).
		OrderBy("next_review_at").Get(ctx)
}

// Candidate is a processing activity that likely needs an assessment and has none of the right
// type: sensitive information (sensitive, s. 12) or profiling (profiling, s. 8.1) need a project
// assessment; information communicated outside Quebec, declared on the activity or on a column
// (outside_quebec), needs one before it goes (s. 17).
type Candidate struct {
	Activity quebecgovernance.ProcessingActivity
	Reasons  []string
}

// Candidates lists the activities that likely need an assessment, by name.
func Candidates(ctx context.Context) ([]Candidate, error) {
	var sensitive, profiling, outside []string
	for _, row := range privacy.From(ctx).Inventory() {
		if row["category"] == string(quebec.Sensitive) {
			sensitive = append(sensitive, row["model"])
		}
		if row["profiling"] == "true" {
			profiling = append(profiling, row["model"])
		}
		if row["outside_quebec"] == "true" {
			outside = append(outside, row["model"])
		}
	}
	assessments, err := model.Query[Assessment]().WhereNotNull("processing_activity_id").Get(ctx)
	if err != nil {
		return nil, err
	}
	activities, err := model.Query[quebecgovernance.ProcessingActivity]().OrderBy("name").Get(ctx)
	if err != nil {
		return nil, err
	}
	var found []Candidate
	for _, a := range activities {
		has := func(kind AssessmentType) bool {
			return slices.ContainsFunc(assessments, func(x Assessment) bool { return *x.ProcessingActivityID == a.ID && x.Type == kind })
		}
		var models []string
		if a.Models != nil {
			models = a.Models.V
		}
		anyIn := func(list []string) bool {
			return slices.ContainsFunc(models, func(m string) bool { return slices.Contains(list, m) })
		}
		var reasons []string
		if !has(Project) {
			if anyIn(sensitive) {
				reasons = append(reasons, "sensitive")
			}
			if anyIn(profiling) {
				reasons = append(reasons, "profiling")
			}
		}
		declared := a.OutsideQuebec != nil && len(a.OutsideQuebec.V) > 0
		if !has(OutsideQuebec) && (declared || anyIn(outside)) {
			reasons = append(reasons, "outside_quebec")
		}
		if reasons != nil {
			found = append(found, Candidate{a, reasons})
		}
	}
	return found, nil
}

// ScoredRisk is a risk with its levels.
type ScoredRisk struct {
	Risk
	Level         RiskLevel `json:"level"`
	ResidualLevel RiskLevel `json:"residual_level"`
}

// Exported is an assessment as JSON.
type Exported struct {
	Title                 string         `json:"title"`
	Type                  AssessmentType `json:"type"`
	ProcessingActivity    *string        `json:"processing_activity"`
	Description           *string        `json:"description"`
	Necessity             *string        `json:"necessity"`
	Risks                 []ScoredRisk   `json:"risks"`
	HighestResidualRisk   *RiskLevel     `json:"highest_residual_risk"`
	PersonInChargeOpinion *string        `json:"person_in_charge_opinion"`
	Destination           *string        `json:"destination"`
	LegalFramework        *string        `json:"legal_framework"`
	AdequateProtection    *bool          `json:"adequate_protection"`
	Portability           *bool          `json:"portability"`
	AllowsCommunication   bool           `json:"allows_communication"`
	Status                string         `json:"status"`
	ApprovedAt            *time.Time     `json:"approved_at"`
	ApprovedBy            *string        `json:"approved_by"`
	NextReviewAt          *time.Time     `json:"next_review_at"`
}

// Export returns the assessment with each risk's level and residual level and the activity's name.
func Export(ctx context.Context, a Assessment) (Exported, error) {
	out := Exported{Title: a.Title, Type: a.Type, Description: a.Description, Necessity: a.Necessity, Risks: []ScoredRisk{},
		PersonInChargeOpinion: a.PersonInChargeOpinion, Destination: a.Destination, LegalFramework: a.LegalFramework,
		AdequateProtection: a.AdequateProtection, Portability: a.Portability, AllowsCommunication: a.AllowsCommunication(),
		Status: a.Status, ApprovedAt: a.ApprovedAt, ApprovedBy: a.ApprovedBy, NextReviewAt: a.NextReviewAt}
	if a.ProcessingActivityID != nil {
		activity, err := model.Find[quebecgovernance.ProcessingActivity](ctx, *a.ProcessingActivityID)
		if err != nil && !db.IsNotFound(err) {
			return Exported{}, err
		}
		if err == nil {
			out.ProcessingActivity = &activity.Name
		}
	}
	for _, r := range a.RiskList() {
		level, err1 := r.Level()
		residual, err2 := r.ResidualLevel()
		if err := errors.Join(err1, err2); err != nil {
			return Exported{}, err
		}
		out.Risks = append(out.Risks, ScoredRisk{r, level, residual})
	}
	highest, err := a.HighestRisk(true)
	if err != nil {
		return Exported{}, err
	}
	if highest != 0 {
		out.HighestResidualRisk = &highest
	}
	return out, nil
}

// PiaCommand is quebec:pia [--json]: the assessments, then the activities still missing one.
type PiaCommand struct{ json bool }

func (*PiaCommand) Name() string { return "quebec:pia" }
func (*PiaCommand) Description() string {
	return "List privacy impact assessments (Quebec Law 25, ss. 3.3 and 17) and the processing activities that may still need one"
}
func (c *PiaCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.json, "json", false, "Output every assessment as JSON")
}
func (c *PiaCommand) Run(ctx context.Context, out *console.Console) error {
	assessments, err := model.Query[Assessment]().OrderBy("title").Get(ctx)
	if err != nil {
		return err
	}
	if c.json {
		all := []Exported{}
		for _, a := range assessments {
			e, err := Export(ctx, a)
			if err != nil {
				return err
			}
			all = append(all, e)
		}
		b, err := json.MarshalIndent(all, "", "  ")
		if err != nil {
			return err
		}
		out.Line(string(b))
		return nil
	}
	dash := func(l RiskLevel) string {
		if l == 0 {
			return "-"
		}
		return l.String()
	}
	for _, a := range assessments {
		due := ""
		if a.IsReviewDue() {
			due = " (review due)"
		}
		before, err1 := a.HighestRisk(false)
		after, err2 := a.HighestRisk(true)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		next := "-"
		if a.NextReviewAt != nil {
			next = a.NextReviewAt.Format(time.DateOnly)
		}
		out.Linef("#%d %s | %s | %s%s | %d risk(s) | highest %s (%s residual) | next review %s", a.ID, a.Title, a.Type,
			a.Status, due, len(a.RiskList()), dash(before), dash(after), next)
	}
	candidates, err := Candidates(ctx)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		out.Linef("No assessment for [%s]: %s", c.Activity.Name, strings.Join(c.Reasons, ", "))
	}
	if len(assessments) == 0 && len(candidates) == 0 {
		out.Line("No assessments, and no processing activity that obviously needs one.")
	}
	return nil
}

// Migrations creates quebec_impact_assessments; Register adds it.
var Migrations = []db.Migration{{Name: "2026_12_07_999600_create_quebec_impact_assessments_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "quebec_impact_assessments", func(t *schema.Blueprint) {
		t.ID()
		t.String("title")
		t.String("type").Length(20).Default("project")
		// quebecgovernance.ProcessingActivity, no foreign key so the migration order doesn't matter.
		t.BigInteger("processing_activity_id").Nullable().Index()
		t.Text("description").Nullable()
		t.Text("necessity").Nullable()
		t.JSON("risks").Nullable()
		t.Text("person_in_charge_opinion").Nullable()
		// Outside Quebec (s. 17).
		t.String("destination").Nullable()
		t.Text("legal_framework").Nullable()
		t.Boolean("adequate_protection").Nullable()
		// Project (s. 3.3): the system can communicate computerized information in a structured,
		// commonly used format.
		t.Boolean("portability").Nullable()
		t.String("status").Length(10).Default("draft")
		t.Timestamp("approved_at").Nullable()
		t.String("approved_by").Nullable()
		t.Timestamp("next_review_at").Nullable().Index()
		t.Timestamps()
	})
}}}
