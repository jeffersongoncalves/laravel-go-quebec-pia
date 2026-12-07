![Laravel Go Quebec PIA](banners/laravel-go-quebec-pia.png)

# Laravel Go Quebec PIA

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-quebec-pia?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-quebec-pia/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-quebec-pia/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-quebec-pia/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-quebec-pia?style=flat-square)](LICENSE.md)

Quebec Law 25 privacy impact assessments (évaluation des facteurs relatifs à la vie privée, EFVP) for [Laravel for Go](https://go.laravel.com): a project assessment (s. 3.3), one before communicating personal information outside Quebec (s. 17) or for research (s. 21). Score its risks (likelihood x impact, 1 to 3, LINDDUN threats) before and after the measures, record the person in charge's opinion, conclude on adequate protection outside Quebec, approve it and review it periodically. `Candidates` lists the [laravel-go-quebec-governance](https://github.com/jeffersongoncalves/laravel-go-quebec-governance) processing activities that likely need one.

Go port of [jeffersongoncalves/laravel-quebec-pia](https://github.com/jeffersongoncalves/laravel-quebec-pia).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.
>
> This module gives you tooling. It does not make you compliant on its own.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-quebec-pia
```

```go
import "github.com/jeffersongoncalves/laravel-go-quebec-pia"

laravel.Options{
	Packages: []laravel.Package{
		quebec.New(func(cfg *privacy.Config) { cfg.Models = ... }),
		quebecgovernance.New(),
		quebecpia.New(), // quebec_impact_assessments migration + quebec:pia
	},
}
```

| Env | Default | |
|---|---|---|
| `QUEBEC_PIA_REVIEW_MONTHS` | `12` | Months between reviews of an approved assessment |

## Usage

```go
a, err := quebecpia.Draft(ctx, quebecpia.Content{
	Title: "Patient records", ProcessingActivityID: &care.ID, Necessity: "...",
	Risks: []quebecpia.Risk{
		quebecpia.Risk{Title: "Leak of diagnoses", Threat: quebecpia.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	},
})
a.HighestRisk(false) // high (2 x 3)
a.HighestRisk(true)  // medium, after the measures

pia := quebecpia.From(ctx)
pia.Approve(ctx, &a, "Bia")                 // next review in 12 months
quebecpia.Revise(ctx, &a, content)          // any edit sends it back to draft
quebecpia.DueForReview(ctx)
quebecpia.Candidates(ctx)                   // sensitive (s. 12), profiling (s. 8.1), outside_quebec (s. 17)
quebecpia.Export(ctx, a)                    // JSON-ready, each risk with level and residual_level

adequate := true
transfer, _ := quebecpia.Draft(ctx, quebecpia.Content{
	Title: "Analytics in the US", Type: quebecpia.OutsideQuebec, ProcessingActivityID: &analytics.ID,
	Risks: risks, Destination: "United States", AdequateProtection: &adequate, // s. 17
})
transfer.AllowsCommunication() // only once approved with adequate protection
```

Types: `Project` (default, s. 3.3), `OutsideQuebec` (s. 17), `Research` (s. 21). A project assessment does not cover a communication outside Quebec: `Candidates` keeps asking for one of each type it needs.

```bash
your-app quebec:pia [--json]
```

Errors come back as `error` (a likelihood or impact outside 1 to 3, approving without risks, or outside Quebec without a destination and a conclusion on adequate protection, query errors). Differences from the PHP package: no admin screen; the review interval is a `privacy.Period` in code (`QUEBEC_PIA_REVIEW_MONTHS` from env).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
