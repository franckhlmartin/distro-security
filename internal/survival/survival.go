package survival

import (
	"fmt"
	"math"
	"sort"
)

const (
	z95 = 1.959963984540054
	eps = 1e-12
)

// Sample is one observation entering the Kaplan-Meier estimator.
// Excluded rows (not_affected, not_shipped, pre_disclosure, point_release)
// must be filtered out before calling Estimate.
type Sample struct {
	Days  int
	Event bool // true only when status == "fixed"
}

// Point is one event-time step on the Kaplan-Meier survival curve.
type Point struct {
	Day      int     `json:"day"`
	AtRisk   int     `json:"at_risk"`
	Events   int     `json:"events"`
	Censored int     `json:"censored"`
	Survival float64 `json:"survival"`
	SE       float64 `json:"se"`
	Low95    float64 `json:"low95"`
	High95   float64 `json:"high95"`
}

// Percentile holds a single estimated quantile and its 95% confidence bounds.
type Percentile struct {
	Value  *int   `json:"value,omitempty"`
	Low    *int   `json:"low,omitempty"`
	High   *int   `json:"high,omitempty"`
	Status string `json:"status"` // "ok" or "insufficient"
}

// Result holds the full Kaplan-Meier estimate and summary percentiles.
type Result struct {
	N       int        `json:"n"`
	Events  int        `json:"events"`
	MinRisk int        `json:"min_risk"`
	Points  []Point    `json:"points"`
	P50     Percentile `json:"p50"`
	P90     Percentile `json:"p90"`
	P95     Percentile `json:"p95"`
	P99     Percentile `json:"p99"`
}

// MinRiskSet returns the truncation risk-set floor: min(10, ceil(0.05 * n)), minimum 1.
func MinRiskSet(n int) int {
	if n <= 0 {
		return 1
	}
	m := int(math.Ceil(0.05 * float64(n)))
	if m < 1 {
		m = 1
	}
	if m > 10 {
		m = 10
	}
	return m
}

// Estimate computes the Kaplan-Meier survival curve, Greenwood standard errors,
// Kalbfleisch-Prentice log-log 95% confidence intervals, and p50/p90/p95/p99.
func Estimate(samples []Sample) Result {
	n := len(samples)
	res := Result{
		N:       n,
		MinRisk: MinRiskSet(n),
		P50:     Percentile{Status: "insufficient"},
		P90:     Percentile{Status: "insufficient"},
		P95:     Percentile{Status: "insufficient"},
		P99:     Percentile{Status: "insufficient"},
	}
	if n == 0 {
		return res
	}

	sorted := make([]Sample, n)
	copy(sorted, samples)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Days != sorted[j].Days {
			return sorted[i].Days < sorted[j].Days
		}
		// Events before censoring on ties.
		return sorted[i].Event && !sorted[j].Event
	})

	atRisk := n
	surv := 1.0
	greenwoodSum := 0.0
	totalEvents := 0

	for i := 0; i < n; {
		day := sorted[i].Days
		ev := 0
		cens := 0
		for i < n && sorted[i].Days == day {
			if sorted[i].Event {
				ev++
			} else {
				cens++
			}
			i++
		}
		if ev > 0 {
			totalEvents += ev
			surv *= 1.0 - float64(ev)/float64(atRisk)
			if atRisk > ev {
				greenwoodSum += float64(ev) / (float64(atRisk) * float64(atRisk-ev))
			}
			se := surv * math.Sqrt(greenwoodSum)
			lo, hi := logLogCI(surv, greenwoodSum)
			res.Points = append(res.Points, Point{
				Day:      day,
				AtRisk:   atRisk,
				Events:   ev,
				Censored: cens,
				Survival: surv,
				SE:       se,
				Low95:    lo,
				High95:   hi,
			})
		}
		atRisk -= ev + cens
	}

	res.Events = totalEvents
	allFixed := totalEvents == n

	res.P50 = quantile(res.Points, 0.50, res.MinRisk, allFixed)
	res.P90 = quantile(res.Points, 0.10, res.MinRisk, allFixed)
	res.P95 = quantile(res.Points, 0.05, res.MinRisk, allFixed)
	res.P99 = quantile(res.Points, 0.01, res.MinRisk, allFixed)
	return res
}

func logLogCI(surv, greenwoodSum float64) (float64, float64) {
	if surv >= 1.0-eps {
		return 1.0, 1.0
	}
	if surv <= eps {
		return 0.0, 0.0
	}
	if greenwoodSum <= 0 {
		return surv, surv
	}
	seLogLog := math.Sqrt(greenwoodSum) / math.Abs(math.Log(surv))
	lo := math.Pow(surv, math.Exp(z95*seLogLog))
	hi := math.Pow(surv, math.Exp(-z95*seLogLog))
	if lo < 0 {
		lo = 0
	}
	if hi > 1 {
		hi = 1
	}
	return lo, hi
}

func intPtr(v int) *int {
	return &v
}

func quantile(pts []Point, targetSurv float64, minRisk int, allFixed bool) Percentile {
	p := Percentile{Status: "insufficient"}
	if len(pts) == 0 {
		return p
	}
	crossedIdx := -1
	for i, pt := range pts {
		if pt.Survival <= targetSurv+eps {
			crossedIdx = i
			break
		}
	}
	if crossedIdx < 0 {
		return p
	}
	// Risk set is monotonically non-increasing, so checking AtRisk at crossing
	// is equivalent to checking crossing <= last day with AtRisk >= minRisk.
	if !allFixed && pts[crossedIdx].AtRisk < minRisk {
		return p
	}
	p.Status = "ok"
	p.Value = intPtr(pts[crossedIdx].Day)
	for _, pt := range pts {
		if p.Low == nil && pt.Low95 <= targetSurv+eps {
			p.Low = intPtr(pt.Day)
		}
		if p.High == nil && pt.High95 <= targetSurv+eps {
			p.High = intPtr(pt.Day)
		}
	}
	return p
}

// Delta represents a conservative comparison between two percentile estimates.
type Delta struct {
	Days      *int
	Direction string // "improved", "regressed", "flat", "na"
	Label     string
}

// ComparePercentiles flags an improvement or regression only when both
// percentiles are "ok" and their 95% confidence intervals do not overlap.
func ComparePercentiles(curr, prev Percentile) Delta {
	if curr.Status != "ok" || prev.Status != "ok" || curr.Value == nil || prev.Value == nil {
		return Delta{Direction: "na", Label: "n/a"}
	}
	if curr.Low == nil || curr.High == nil || prev.Low == nil || prev.High == nil {
		return Delta{Direction: "flat", Label: "flat (within CI)"}
	}
	diff := *curr.Value - *prev.Value
	if *curr.High < *prev.Low {
		return Delta{Days: &diff, Direction: "improved", Label: fmt.Sprintf("%d d", diff)}
	}
	if *curr.Low > *prev.High {
		return Delta{Days: &diff, Direction: "regressed", Label: fmt.Sprintf("+%d d", diff)}
	}
	return Delta{Days: &diff, Direction: "flat", Label: "flat (within CI)"}
}
